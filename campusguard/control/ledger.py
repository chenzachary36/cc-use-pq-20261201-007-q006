from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack

PAGE_MAX = 100


def write(tx: Tx, action: str, subject: str, metadata: dict) -> int:
    return tx.run(
        "INSERT INTO history(tick, action, subject, metadata) VALUES (?, ?, ?, ?)",
        (tx.now, action, subject, c.dump(metadata)),
    ).lastrowid


def listing(tx: Tx, *, after: int, through: int | None, limit: int, subject: str | None) -> dict:
    if through is None:
        through = max(after, tx.one("SELECT coalesce(max(id),0) AS upper FROM history")["upper"])
    if through < after:
        raise c.bad("结束游标不能小于开始游标")
    clause = "WHERE id>? AND id<=?"
    values = (after, through)
    if subject is not None:
        clause += " AND subject=?"
        values += (subject,)
    rows = tx.rows("SELECT id,tick,action,subject,metadata FROM history " + clause + " ORDER BY id LIMIT ?",
                   (*values, limit + 1))
    events = [{**dict(row), "metadata": unpack(row["metadata"])} for row in rows[:limit]]
    return {
        "events": events,
        "through": through,
        "next": events[-1]["id"] if len(rows) > limit else None,
    }
