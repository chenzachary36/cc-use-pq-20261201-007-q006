from __future__ import annotations

from .. import codec as c, policy
from ..storage import Tx, unpack
from . import inventory, ledger


def visit(tx: Tx, *, after: int, through: int | None, limit: int, state: str | None, gateway: str | None) -> dict:
    if through is None:
        through = max(after, tx.one("SELECT coalesce(max(id),0) AS upper FROM finding")["upper"])
    if through < after:
        raise c.bad("结束游标不能小于开始游标")
    clauses = ["id>?", "id<=?"]
    args = [after, through]
    for key, value in (("state", state), ("gateway", gateway)):
        if value is not None:
            clauses.append(key + "=?")
            args.append(value)
    rows = tx.rows("SELECT * FROM finding WHERE " + " AND ".join(clauses) + " ORDER BY id LIMIT ?",
                   (*args, limit + 1))
    records = [{**dict(row), "detail": unpack(row["detail"])} for row in rows[:limit]]
    return {"findings": records, "through": through, "next": records[-1]["id"] if len(rows) > limit else None}


def close(tx: Tx, number: int, reason: str, *, gateway: str | None) -> dict:
    row = tx.one("SELECT * FROM finding WHERE id=?", (number,))
    if row is None or (gateway is not None and row["gateway"] != gateway):
        raise c.missing("异常记录")
    if row["state"] == "closed":
        if row["resolution"] != reason:
            raise c.Rejected("resolution_conflict", "该异常已有不同的处置结论")
        return {"id": number, "state": "closed", "resolved_at": row["resolved_at"], "replayed": True}
    tx.run("UPDATE finding SET state='closed',resolved_at=?,resolution=? WHERE id=?", (tx.now, reason, number))
    ledger.write(tx, "finding_closed", row["gateway"], {"id": number, "reason": reason})
    return {"id": number, "state": "closed", "resolved_at": tx.now, "replayed": False}


def overview(tx: Tx, code: str, day_start: int, day_end: int) -> dict:
    gateway = inventory.gateway_record(tx, code)
    c.span(day_start, day_end, maximum=31 * policy.DAY)
    findings = tx.rows(
        "SELECT code, state, count(*) AS n FROM finding WHERE gateway=? AND observed>=? AND observed<? "
        "GROUP BY code,state ORDER BY code,state",
        (code, day_start, day_end),
    )
    counts = tx.rows(
        "SELECT kind,count(*) AS n FROM receipt WHERE gateway=? AND claimed_at>=? AND claimed_at<? "
        "GROUP BY kind ORDER BY kind", (code, day_start, day_end),
    )
    return {
        "gateway": code, "sampled_at": tx.now, "needs_reconcile": bool(gateway["reconcile"]),
        "active_generation": gateway["active_plan"] or 0, "stream_head": gateway["stream_head"],
        "findings": [dict(row) for row in findings], "packets": [dict(row) for row in counts],
    }


def describe_receipt(tx: Tx, gateway: str, sequence: int) -> dict:
    row = tx.one(
        "SELECT received_at,claimed_at,response FROM receipt WHERE gateway=? AND sequence=?",
        (gateway, sequence),
    )
    if row is None:
        raise c.missing("收录报文")
    return {
        **unpack(row["response"]), "received_at": row["received_at"], "claimed_at": row["claimed_at"],
    }
