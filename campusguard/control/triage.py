from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack
from . import inventory, ledger

LEVELS = {"unexpected_allow": "critical", "policy_drift": "high", "local_hold": "high", "unexpected_deny": "service"}
SQL_ORDER = "CASE f.code WHEN 'unexpected_allow' THEN 0 WHEN 'policy_drift' THEN 1 WHEN 'local_hold' THEN 1 ELSE 2 END"


def queue(tx: Tx, *, site: str | None, limit: int, after_rank: int, after_id: int) -> dict:
    clauses = ["f.state='open'", f"({SQL_ORDER}>? OR ({SQL_ORDER}=? AND f.id>?))"]
    params = [after_rank, after_rank, after_id]
    if site is not None:
        clauses.append("g.site=?")
        params.append(site)
    rows = tx.rows(
        "SELECT f.*,g.site," + SQL_ORDER + " AS priority FROM finding f JOIN gateway g ON g.code=f.gateway "
        "WHERE " + " AND ".join(clauses) + " ORDER BY priority,f.id LIMIT ?",
        (*params, limit + 1),
    )
    cards = []
    for item in rows[:limit]:
        cards.append({
            "id": item["id"], "gateway": item["gateway"], "site": item["site"], "sequence": item["sequence"],
            "priority": LEVELS[item["code"]], "rank": item["priority"], "code": item["code"],
            "first_observed": item["observed"], "context": unpack(item["detail"]),
        })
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
