from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack
from . import inventory, ledger

LEVELS = {
    "unexpected_allow": "critical", "policy_drift": "high", "local_hold": "high",
    "unexpected_deny": "service", "attribution_pending": "verify",
}
SQL_ORDER = (
    "CASE f.code WHEN 'unexpected_allow' THEN 0 WHEN 'policy_drift' THEN 1 "
    "WHEN 'local_hold' THEN 1 WHEN 'attribution_pending' THEN 3 ELSE 2 END"
)


def queue(tx: Tx, *, site: str | None, limit: int, after_rank: int, after_id: int,
          access: str | None = None, unassigned: bool = False) -> dict:
    clauses = ["f.state='open'", f"({SQL_ORDER}>? OR ({SQL_ORDER}=? AND f.id>?))"]
    params = [after_rank, after_rank, after_id]
    if site is not None:
        clauses.append("g.site=?")
        params.append(site)
    if access is not None:
        # 待核实记录没有可归属的班级，不随按班筛选出现。
        clauses.append("f.access=?")
        params.append(access)
    if unassigned:
        clauses.append("f.code='attribution_pending'")
    rows = tx.rows(
        "SELECT f.*,g.site," + SQL_ORDER + " AS priority FROM finding f JOIN gateway g ON g.code=f.gateway "
        "WHERE " + " AND ".join(clauses) + " ORDER BY priority,f.id LIMIT ?",
        (*params, limit + 1),
    )
    cards = []
    for item in rows[:limit]:
        detail = unpack(item["detail"])
        pending = item["code"] == "attribution_pending"
        card = {
            "id": item["id"], "gateway": item["gateway"], "site": item["site"], "sequence": item["sequence"],
            "priority": LEVELS[item["code"]], "rank": item["priority"], "code": item["code"],
            "first_observed": item["observed"], "context": detail,
            # 待核实记录不属于任何一个班；其余记录按可信接入归属归班。
            "class": None if pending else item["access"],
            "verify": pending,
        }
        if pending:
            card["attribution"] = "unresolved"
            card["late_evidence"] = detail.get("late_evidence")
        cards.append(card)
    cursor = {"rank": cards[-1]["rank"], "id": cards[-1]["id"]} if len(rows) > limit else None
    return {"open": cards, "next": cursor}


def review_batch(tx: Tx, raw) -> dict:
    data = c.object_of(raw, {
        "gateway": c.identifier,
        "items": c.many(lambda item: c.object_of(item, {
            "id": c.seq,
            "reference": c.text(100),
            "decision": c.choice("confirmed", "operational_exception", "unresolved"),
        }), 1, 30),
    })
    node = inventory.gateway_record(tx, data["gateway"])
    ids = [item["id"] for item in data["items"]]
    if len(ids) != len(set(ids)):
        raise c.bad("同一复核内不能重复引用异常记录")
    for finding in ids:
        match = tx.one("SELECT 1 FROM finding WHERE id=? AND gateway=? AND state='open'", (finding, node["code"]))
        if match is None:
            raise c.Rejected("finding_unavailable", "异常不存在或已处置，请刷新工作列表")
    recorded = []
    for decision in data["items"]:
        if decision["decision"] == "unresolved":
            recorded.append({"id": decision["id"], "recorded": False})
            continue
        cursor = ledger.write(tx, "finding_reviewed", node["code"], decision)
        recorded.append({"id": decision["id"], "recorded": True, "audit_id": cursor})
    return {"gateway": node["code"], "recorded": recorded}
