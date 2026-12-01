from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack
from . import inventory, ledger, releases


def read(tx: Tx, name: str, gateway: str):
    return tx.one(
        "SELECT * FROM review WHERE release=? AND gateway=? AND revoked_at IS NULL",
        (name, gateway),
    )


def data_digest(release, spec: dict, gateway: str, base: int) -> str:
    return c.digest({
        "release": release["code"], "recorded_at": release["recorded_at"],
        "gateway": gateway, "baseline": base, "from": spec["from"],
        "until": spec["until"], "bundle": spec["gateways"][gateway],
    })


def scope(tx: Tx, name: str, gateway: str):
    release = releases.release_record(tx, name)
    spec = unpack(release["spec"])
    if gateway not in spec["gateways"]:
        raise c.Rejected("outside_release", "网关不在发布计划范围")
    node = inventory.gateway_record(tx, gateway)
    base = node["active_plan"] or 0
    proof = data_digest(release, spec, gateway, base)
    return spec, node, base, proof


def summary(tx: Tx, name: str, gateway: str) -> dict:
    spec, node, base, proof = scope(tx, name, gateway)
    grant = read(tx, name, gateway)
    return {
        "release": name, "gateway": gateway, "baseline": base, "approval_digest": proof,
        "approval": dict(grant) if grant else None,
        "matches": grant is not None and grant["plan_digest"] == proof,
        "before_deadline": tx.now < spec["until"], "gateway_active": bool(node["active"]),
    }


def approve(tx: Tx, raw: object) -> dict:
    item = c.object_of(raw, {
        "release": c.identifier, "gateway": c.identifier, "approval_digest": c.hexdigest,
        "reviewer": c.text(60), "rationale": c.text(180),
    })
    name, gateway = item["release"], item["gateway"]
    spec, node, base, proof = scope(tx, name, gateway)
    if item["approval_digest"] != proof:
        raise c.Rejected("approval_snapshot_changed", "复核对象已变化，请重新查看拟发布策略")
    if tx.now >= spec["until"] or not node["active"]:
        raise c.Rejected("approval_unavailable", "发布超期或网关已停用")
    releases.check_live_inventory(tx, gateway, spec["gateways"][gateway])
    previous = read(tx, name, gateway)
    if previous:
        fields = ("reviewer", "rationale")
        if previous["plan_digest"] == proof:
            if any(previous[key] != item[key] for key in fields):
                raise c.Rejected("approval_exists", "该计划已有不同复核记录")
            return summary(tx, name, gateway)
        retire_review(tx, previous, "baseline_changed")
    next_id = tx.one("SELECT coalesce(max(id),0)+1 AS n FROM review WHERE release=? AND gateway=?",
                     (name, gateway))["n"]
    tx.run(
        "INSERT INTO review VALUES (?,?,?,?,?,?,?,?,NULL)",
        (name, gateway, next_id, base, proof, item["reviewer"], item["rationale"], tx.now),
    )
    ledger.write(tx, "review_recorded", gateway, {"release": name, "id": next_id, "baseline": base})
    return summary(tx, name, gateway)


def retire_review(tx: Tx, row, reason: str) -> None:
    tx.run("UPDATE review SET revoked_at=? WHERE release=? AND gateway=? AND id=?",
           (tx.now, row["release"], row["gateway"], row["id"]))
    ledger.write(tx, "review_revoked", row["gateway"], {"release": row["release"], "id": row["id"], "reason": reason})


def withdraw(tx: Tx, name: str, gateway: str, reason: str) -> dict:
    approval = read(tx, name, gateway)
    if approval is None:
        raise c.missing("活动复核记录")
    existing = tx.one(
        "SELECT state FROM deployment WHERE gateway=? AND release=? AND state IN ('pending','applied')",
        (gateway, name),
    )
    if existing:
        raise c.Rejected("delivery_underway", "已安排交付的计划必须由网关拒绝或由后续策略替换")
    retire_review(tx, approval, reason)
    return {"release": name, "gateway": gateway, "review": approval["id"], "withdrawn": True}


def require_current(tx: Tx, name: str, gateway: str) -> dict:
    result = summary(tx, name, gateway)
    if not result["matches"]:
        raise c.Rejected("approval_required", "请先复核本次拟发布策略及其对应的父代际")
    return result["approval"]


def past(tx: Tx, name: str, gateway: str, after: int, limit: int) -> dict:
    scope(tx, name, gateway)
    matches = tx.rows(
        "SELECT * FROM review WHERE release=? AND gateway=? AND id>? ORDER BY id LIMIT ?",
        (name, gateway, after, limit + 1),
    )
    records = [dict(row) for row in matches[:limit]]
    return {"reviews": records, "next": records[-1]["id"] if len(matches) > limit else None}
