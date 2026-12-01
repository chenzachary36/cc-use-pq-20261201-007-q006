from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack
from . import inventory, releases

HEARTBEAT_MAX_AGE = 900
PENDING_MAX_AGE = 600


def installed_window(plan, now: int) -> str:
    if plan is None:
        return "not_confirmed"
    body = unpack(plan["body"])
    if now < body["from"]:
        return "awaiting_window"
    if now >= body["until"]:
        return "expired"
    return "in_window"


def pending_status(plan, now: int) -> str | None:
    if plan is None:
        return None
    latency = now - plan["planned_at"]
    if installed_window(plan, now) == "expired":
        return "waiting_for_expired_manifest_receipt"
    if latency >= PENDING_MAX_AGE:
        return "receipt_overdue"
    return "waiting_for_receipt"


def last_heartbeat(tx: Tx, code: str):
    item = tx.one(
        "SELECT claimed_at,received_at,sequence,response FROM receipt WHERE gateway=? AND kind='heartbeat' "
        "ORDER BY sequence DESC LIMIT 1",
        (code,),
    )
    if item is None:
        return None
    response = unpack(item["response"])
    return {
        "observed_at": item["claimed_at"], "received_at": item["received_at"], "sequence": item["sequence"],
        "state": response["state"], "finding": response["finding"],
    }


def installed_access_layout(plan) -> dict | None:
    if plan is None:
        return None
    body = unpack(plan["body"])
    return {row["code"]: row.get("access") for row in body["segments"]}


def access_layout(tx: Tx, node, plan) -> str:
    approved = installed_access_layout(plan)
    if approved is None:
        return "not_confirmed"
    directory = {row["code"]: row["access"] for row in inventory.gateway_segments(tx, node["code"])}
    return "approved_grouping" if approved == directory else "directory_ahead"


def health_row(tx: Tx, node) -> dict:
    code = node["code"]
    current = releases.deployment(tx, code, node["active_plan"]) if node["active_plan"] else None
    queued = tx.one("SELECT * FROM deployment WHERE gateway=? AND state='pending'", (code,))
    heartbeat = last_heartbeat(tx, code)
    age = max(0, tx.now - heartbeat["observed_at"]) if heartbeat else None
    staleness = age is None or age >= HEARTBEAT_MAX_AGE
    timing = installed_window(current, tx.now)
    pending = pending_status(queued, tx.now)
    attached = None
    if heartbeat:
        attached = heartbeat["state"] if not staleness else "stale"
    if not node["active"]:
        state = "retired"
    elif node["reconcile"]:
        state = "needs_reconcile"
    elif pending in ("receipt_overdue", "waiting_for_expired_manifest_receipt"):
        state = "delivery_attention"
    elif timing != "in_window":
        state = timing
    elif staleness:
        state = "needs_heartbeat"
    elif current and heartbeat["sequence"] < ack_sequence(tx, code, current["generation"]):
        state = "needs_new_heartbeat"
    else:
        state = "confirmed"
    unresolved = tx.one("SELECT count(*) AS n FROM finding WHERE gateway=? AND state='open'", (code,))["n"]
    return {
        "code": code,
        "site": node["site"],
        "state": state,
        "active_generation": node["active_plan"] or 0,
        "confirmed_window": timing,
        "access_layout": access_layout(tx, node, current),
        "pending_generation": queued["generation"] if queued else None,
        "pending_status": pending,
        "last_heartbeat": heartbeat,
        "heartbeat_observed_age": age,
        "heartbeat_trust": attached,
        "open_findings": unresolved,
    }


def ack_sequence(tx: Tx, code: str, generation: int) -> int:
    delivery = releases.deployment(tx, code, generation)
    return delivery["receipt_sequence"] or 0


def fleet(tx: Tx, *, site: str | None, after: str, limit: int, include_retired: bool) -> dict:
    args = [after]
    condition = "code>?"
    if site is not None:
        condition += " AND site=?"
        args.append(site)
    if not include_retired:
        condition += " AND active=1"
    rows = tx.rows("SELECT * FROM gateway WHERE " + condition + " ORDER BY code LIMIT ?", (*args, limit + 1))
    views = [health_row(tx, node) for node in rows[:limit]]
    return {
        "sampled_at": tx.now, "gateways": views, "next": views[-1]["code"] if len(rows) > limit else None,
        "scope": "health_page",
    }


def timeline(tx: Tx, code: str, *, after: int, limit: int) -> dict:
    inventory.gateway_record(tx, code)
    deployments = tx.rows("SELECT * FROM deployment WHERE gateway=? AND generation>? ORDER BY generation LIMIT ?",
                          (code, after, limit + 1))
    entries = []
    for item in deployments[:limit]:
        node = unpack(item["body"])
        entries.append({
            **releases.plan_view(item), "rule_count": len(node["rules"]),
            "from": node["from"], "until": node["until"], "confirmed_receipt": item["receipt_sequence"],
        })
    return {"gateway": code, "deliveries": entries, "next": entries[-1]["generation"] if len(deployments) > limit else None}


def explain(tx: Tx, code: str, sequence: int) -> dict:
    inventory.gateway_record(tx, code)
    row = tx.one("SELECT * FROM receipt WHERE gateway=? AND sequence=?", (code, sequence))
    if row is None:
        raise c.missing("收录报文")
    response = unpack(row["response"])
    if row["kind"] == "ack":
        generation = response["generation"]
        delivery = releases.deployment(tx, code, generation)
        return {
            "sequence": sequence, "kind": "ack", "outcome": response["state"],
            "delivery": releases.plan_view(delivery), "observed_at": row["claimed_at"],
            "recorded_at": row["received_at"],
        }
    findings = tx.rows("SELECT id,code,state,detail FROM finding WHERE gateway=? AND sequence=? ORDER BY id", (code, sequence))
    linked = tx.one(
        "SELECT a.sequence,a.state,a.assessment FROM attribution_pending a WHERE a.gateway=? AND a.evidence_sequence=?",
        (code, sequence),
    )
    answer = {
        "sequence": sequence, "kind": row["kind"], "observed_at": row["claimed_at"],
        "recorded_at": row["received_at"], "outcome": response["state"],
        "findings": [{**dict(finding), "detail": unpack(finding["detail"])} for finding in findings],
    }
    if linked is not None:
        answer["attribution_evidence"] = {
            "origin_sequence": linked["sequence"], "state": linked["state"],
            "assessment": unpack(linked["assessment"]) if linked["assessment"] else None,
        }
    return answer



def chain(tx: Tx, code: str, generation: int) -> dict:
    inventory.gateway_record(tx, code)
    installed = releases.deployment(tx, code, generation)
    if installed is None:
        raise c.missing("发布代际")
    record = tx.one(
        "SELECT id,baseline,reviewer,rationale,approved_at,revoked_at FROM review "
        "WHERE release=? AND gateway=? AND id=?",
        (installed["release"], code, installed["review_id"]),
    )
    frozen = unpack(installed["body"])
    statement = None
    if installed["receipt_sequence"] is not None:
        received = tx.one(
            "SELECT sequence,claimed_at,received_at,response FROM receipt WHERE gateway=? AND sequence=?",
            (code, installed["receipt_sequence"]),
        )
        statement = {
            **dict(received), "response": unpack(received["response"]),
        }
    return {
        "delivery": releases.plan_view(installed),
        "approval": dict(record), "receipt": statement,
        "effective_window": {"from": frozen["from"], "until": frozen["until"]},
        "terminal_state": installed["state"] in {"rejected", "closed"},
    }
