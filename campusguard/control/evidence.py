from __future__ import annotations

import ipaddress

from .. import codec as c, policy, wire
from ..gateway import messages
from ..storage import Tx, unpack
from . import inventory, ledger, releases

FUTURE_TOLERANCE = 30


def add_finding(tx: Tx, event: dict, code: str, detail: dict, *, segment=None, endpoint=None, access=None) -> int:
    return tx.run(
        "INSERT INTO finding(gateway,sequence,epoch,observed,segment,endpoint,access,code,detail) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (event["gateway"], event["sequence"], event["generation"] or None, event["at"], segment, endpoint,
         access, code, c.dump(detail)),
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


def resolve_pending(tx: Tx, gateway, receipt: dict, event: dict) -> dict | None:
    """
    迟到的可信接入证据只用于缩小当时可以确认的范围。
    原记录的观察条件、当时是否放行和当时所用策略都保持不变。
    """
    if receipt["kind"] != "flow" or event is None or event["flow"].get("access") is None:
        return None
    candidates = tx.rows(
        "SELECT * FROM attribution_pending WHERE gateway=? AND state='pending' AND evidence_sequence IS NULL "
        "ORDER BY sequence",
        (gateway["code"],),
    )
    at = event["at"]
    access = event["flow"]["access"]
    for origin in candidates:
        if not origin["observed"] <= at < origin["observed"] + policy.RULE_WINDOW:
            continue
        original = unpack(origin["flow"])
        same = (
            original["source"] == event["flow"]["source"]
            and original["address"] == event["flow"]["address"]
            and original["port"] == event["flow"]["port"]
            and original["host"] == event["flow"]["host"]
            and original["transport"] == event["flow"]["transport"]
        )
        if not same:
            continue
        plan = policy_at(tx, gateway["code"], origin["observed"])
        if plan is None:
            continue
        reconstructed = {**original, "access": access}
        decision = policy.CompiledPolicy(unpack(plan["body"])).decide(reconstructed, origin["observed"])
        if decision.attribution != "supplied" or decision.segment is None:
            # 证据里的归属未在该时段策略中登记，无法据此缩小范围。
            continue
        extent = flow_extent({"flow": original, "actual": origin["actual"]})
        assessment = {
            "finding_id": origin["finding_id"],
            "scope": "resolved_by_late_access_evidence",
            "origin": {
                "observed_at": origin["observed"], "actual": origin["actual"], **extent,
            },
            "evidence": {
                "sequence": receipt["sequence"], "observed_at": at,
                "access": access, "attribution": decision.attribution,
                "segment": decision.segment,
            },
            "contemporaneous": {
                "expected_generation": plan["generation"],
                "expected": "allow" if decision.allow else "deny", "reason": decision.reason,
                "endpoint": decision.endpoint, "revision": decision.revision,
                "segment": decision.segment, "access": decision.access,
            },
        }
        tx.run(
            "UPDATE attribution_pending SET state='resolved',evidence_sequence=?,resolved_at=?,assessment=? "
            "WHERE gateway=? AND sequence=?",
            (receipt["sequence"], tx.now, c.dump(assessment), gateway["code"], origin["sequence"]),
        )
        current = unpack(tx.one("SELECT detail FROM finding WHERE id=?", (origin["finding_id"],))["detail"])
        current["late_evidence"] = {
            "sequence": receipt["sequence"], "access": access,
            "attribution": decision.attribution,
            "expected": assessment["contemporaneous"]["expected"],
            "scope": assessment["contemporaneous"]["segment"],
        }
        tx.run("UPDATE finding SET detail=? WHERE id=?", (c.dump(current), origin["finding_id"]))
        ledger.write(tx, "attribution_evidence_linked", gateway["code"], {
            "finding": origin["finding_id"], "origin_sequence": origin["sequence"],
            "evidence_sequence": receipt["sequence"],
        })
        return assessment
    return None


def masked_source(address: str) -> str:
    parsed = ipaddress.ip_address(address)
    return str(ipaddress.ip_network((parsed, 24 if parsed.version == 4 else 64), strict=False))


def context_payload(event: dict, decision, *, expected_generation: int, source_prefix: str) -> dict:
    flow = event["flow"]
    return {
        "actual": event["actual"], "expected": "allow" if decision.allow else "deny",
        "expected_generation": expected_generation, "reason": decision.reason,
        "segment": decision.segment, "access": decision.access, "attribution": decision.attribution,
        "source_prefix": source_prefix,
        "target_address": flow["address"], "target_port": flow["port"], "transport": flow["transport"],
    }


def flow_extent(event: dict) -> dict:
    # 记录当时的观察条件：源前缀、目的端以及是否随报文带有可信接入归属。
    flow = event["flow"]
    return {
        "source_prefix": masked_source(flow["source"]),
        "target_address": flow["address"], "target_port": flow["port"],
        "host": flow["host"], "transport": flow["transport"],
        "access_provided": flow.get("access"),
    }


def mark_attribution_pending(tx: Tx, gateway, event: dict, finding: int) -> None:
    tx.run(
        "INSERT INTO attribution_pending(gateway,sequence,observed,actual,flow,finding_id) VALUES (?,?,?,?,?,?)",
        (gateway["code"], event["sequence"], event["at"], event["actual"], c.dump(event["flow"]), finding),
    )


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
    findings = []
    pending = decision.pending
    payload = context_payload(
        event, decision, expected_generation=expected["generation"] if expected else 0,
        source_prefix=masked_source(event["flow"]["source"]),
    )
    if drift:
        findings.append(add_finding(tx, event, "policy_drift", payload, segment=decision.segment,
                                    endpoint=decision.endpoint, access=decision.access))
    if pending:
        # 当时缺可信隔离归属且无法唯一认领：不按实际放行分摊，单独列为待核实。
        finding = add_finding(tx, event, "attribution_pending", payload,
                              segment=decision.segment, endpoint=decision.endpoint, access=None)
        findings.append(finding)
        mark_attribution_pending(tx, gateway, event, finding)
    else:
        unexpected = decision.allow != actual_allow
        if unexpected:
            kind = "unexpected_allow" if actual_allow else "unexpected_deny"
            findings.append(add_finding(tx, event, kind, payload, segment=decision.segment,
                                        endpoint=decision.endpoint, access=decision.access))
    return {
        "state": "pending" if pending else ("finding" if findings else "consistent"),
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
        if event["kind"] == "flow":
            linked = resolve_pending(tx, gateway, answer, event)
            if linked is not None:
                answer["late_evidence"] = linked
                tx.run("UPDATE receipt SET response=? WHERE gateway=? AND sequence=?",
                       (c.dump(answer), code, event["sequence"]))
        items.append(answer)
    confirmation = wire.send({
        "kind": "upload_confirmation", "gateway": code,
        "receipts": [{key: row[key] for key in ("sequence", "fingerprint")} for row in items],
    }, "controller", key)
    return {"gateway": code, "receipts": items, "confirmation": confirmation}
