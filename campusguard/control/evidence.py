from __future__ import annotations

import ipaddress

from .. import codec as c, policy, wire
from ..gateway import messages
from ..storage import Tx, unpack
from . import inventory, ledger, releases

FUTURE_TOLERANCE = 30


def add_finding(tx: Tx, event: dict, code: str, detail: dict, *, segment=None, endpoint=None) -> int:
    return tx.run(
        "INSERT INTO finding(gateway,sequence,epoch,observed,segment,endpoint,code,detail) VALUES (?,?,?,?,?,?,?,?)",
        (event["gateway"], event["sequence"], event["generation"] or None, event["at"], segment, endpoint,
         code, c.dump(detail)),
    ).lastrowid


def policy_at(tx: Tx, gateway: str, at: int):
    return tx.one(
        "SELECT * FROM deployment WHERE gateway=? AND applied_at IS NOT NULL AND applied_at<=? "
        "AND (settled_at IS NULL OR settled_at>?) ORDER BY generation DESC LIMIT 1",
        (gateway, at, at),
    )


def known_manifest(tx: Tx, event: dict):
    if event["generation"] == 0:
        return None
    plan = releases.deployment(tx, event["gateway"], event["generation"])
    if plan is None or plan["digest"] != event["digest"] or plan["applied_at"] is None:
        return None
    return plan


def history_mismatch(tx: Tx, gateway, event: dict, expected, claimed) -> bool:
    if expected is None:
        mismatch = event["generation"] != 0
    else:
        mismatch = claimed is None or expected["generation"] != claimed["generation"]
    if mismatch or (event["kind"] == "heartbeat" and event["state"] == "local_hold"):
        tx.run("UPDATE gateway SET reconcile=1 WHERE code=?", (gateway["code"],))
    return mismatch


def classify_heartbeat(tx: Tx, gateway, event: dict) -> dict:
    expected = policy_at(tx, gateway["code"], event["at"])
    claimed = known_manifest(tx, event)
    drift = history_mismatch(tx, gateway, event, expected, claimed)
    finding = None
    if drift or event["state"] == "local_hold":
        reason = "policy_drift" if drift else "local_hold"
        finding = add_finding(tx, event, reason, {
            "expected_generation": expected["generation"] if expected else 0,
            "reported_state": event["state"],
        })
    return {"state": "drift" if drift else event["state"], "finding": finding}


def masked_source(address: str) -> str:
    parsed = ipaddress.ip_address(address)
    return str(ipaddress.ip_network((parsed, 24 if parsed.version == 4 else 64), strict=False))


def classify_flow(tx: Tx, gateway, event: dict) -> dict:
    at = event["at"]
    expected = policy_at(tx, gateway["code"], at)
    claimed = known_manifest(tx, event)
    drift = history_mismatch(tx, gateway, event, expected, claimed)
    if expected is None:
        decision = policy.Decision(False, "no_confirmed_policy")
    else:
        evaluator = policy.CompiledPolicy(unpack(expected["body"]))
        decision = evaluator.decide(event["flow"], at)
    actual_allow = event["actual"] == "allow"
    unexpected = decision.allow != actual_allow
    findings = []
    payload = {
        "actual": event["actual"], "expected": "allow" if decision.allow else "deny",
        "expected_generation": expected["generation"] if expected else 0, "reason": decision.reason,
        "source_prefix": masked_source(event["flow"]["source"]),
        "target_port": event["flow"]["port"], "transport": event["flow"]["transport"],
    }
    if drift:
        findings.append(add_finding(tx, event, "policy_drift", payload, segment=decision.segment, endpoint=decision.endpoint))
    if unexpected:
        kind = "unexpected_allow" if actual_allow else "unexpected_deny"
        findings.append(add_finding(tx, event, kind, payload, segment=decision.segment, endpoint=decision.endpoint))
    return {
        "state": "finding" if findings else "consistent",
        "expected": decision.payload(), "actual": event["actual"], "findings": findings,
    }


def stream_position(tx: Tx, gateway, packet: dict, fingerprint: str):
    sequence = packet["sequence"]
    code = gateway["code"]
    if sequence <= gateway["stream_head"]:
        earlier = tx.one("SELECT fingerprint,response FROM receipt WHERE gateway=? AND sequence=?", (code, sequence))
        if earlier and earlier["fingerprint"] == fingerprint:
            return {**unpack(earlier["response"]), "replayed": True}
        raise c.Rejected("sequence_conflict", "同一网关序号已被不同内容使用")
    if sequence != gateway["stream_head"] + 1:
        raise c.Rejected("sequence_gap", "报文序号有缺口，需先补传")
    if packet["kind"] == "ack" and packet["at"] < gateway["last_observed"]:
        raise c.Rejected("time_regression", "策略确认不能早于已接收的后续证据")
    if packet["at"] > tx.now + FUTURE_TOLERANCE:
        raise c.Rejected("time_outside_ingest", "报文时间超出可收录范围")
    return None


def receive_batch(tx: Tx, code: str, payload: object, key: bytes) -> dict:
    envelopes = wire.bounded_batch(payload)
    inventory.verified_gateway(tx, code, key)
    items = []
    for signed in envelopes:
        gateway = inventory.gateway_record(tx, code)
        event = messages.parse(wire.receive(signed, "gateway", key))
        if event["gateway"] != code:
            raise c.Rejected("wrong_gateway", "报文网关与上传范围不同")
        fingerprint = c.digest(signed)
        replay = stream_position(tx, gateway, event, fingerprint)
        if replay:
            items.append(replay)
            continue
        if event["kind"] == "ack":
            outcome = releases.acknowledge(tx, gateway, event)
        elif event["kind"] == "heartbeat":
            outcome = classify_heartbeat(tx, gateway, event)
        else:
            outcome = classify_flow(tx, gateway, event)
        answer = {
            "sequence": event["sequence"], "fingerprint": fingerprint,
            "kind": event["kind"], "replayed": False, **outcome,
        }
        tx.run("INSERT INTO receipt VALUES (?,?,?,?,?,?,?)",
               (code, event["sequence"], event["at"], tx.now, fingerprint, event["kind"], c.dump(answer)))
        tx.run("UPDATE gateway SET stream_head=?,last_observed=max(last_observed,?) WHERE code=?",
               (event["sequence"], event["at"], code))
        items.append(answer)
    confirmation = wire.send({
        "kind": "upload_confirmation", "gateway": code,
        "receipts": [{key: row[key] for key in ("sequence", "fingerprint")} for row in items],
    }, "controller", key)
    return {"gateway": code, "receipts": items, "confirmation": confirmation}
