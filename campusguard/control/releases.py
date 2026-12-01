from __future__ import annotations

import hmac

from .. import codec as c, policy, wire
from ..storage import Tx, unpack
from . import inventory, ledger


def release_record(tx: Tx, name: str):
    row = tx.one("SELECT * FROM release WHERE code=?", (name,))
    if row is None:
        raise c.missing("发布计划")
    return row


def deployment(tx: Tx, gateway: str, generation: int):
    return tx.one(
        "SELECT * FROM deployment WHERE gateway=? AND generation=?",
        (gateway, generation),
    )


def release_view(row) -> dict:
    return {"release": row["code"], "digest": row["digest"], "recorded_at": row["recorded_at"], **unpack(row["spec"])}


def draft(tx: Tx, raw: dict) -> dict:
    request = policy.training_request(raw)
    name = request.pop("release")
    request["targets"].sort()
    request["grants"] = policy.sorted_rules(request["grants"])
    fingerprint = c.digest(request)
    previous = tx.one("SELECT * FROM release WHERE code=?", (name,))
    if previous:
        if previous["digest"] != fingerprint:
            raise c.Rejected("release_conflict", "同编号的发布计划已经冻结，需创建新计划")
        return release_view(previous)
    if tx.now >= request["until"]:
        raise c.Rejected("release_expired", "已经超过发布计划时段")
    live = {}
    for code in request["targets"]:
        gateway = inventory.gateway_record(tx, code)
        if not gateway["active"]:
            raise c.Rejected("gateway_retired", "待部署网关已停用")
        live[code] = {"segments": inventory.gateway_segments(tx, code), "rules": []}
    for grant in request["grants"]:
        subnet = inventory.segment_record(tx, grant["segment"])
        if not subnet["active"] or subnet["gateway"] not in live:
            raise c.Rejected("segment_outside_release", "课程网段不属于发布所选范围")
        endpoint = inventory.endpoint_view(tx, inventory.endpoint_record(tx, grant["endpoint"]))
        if not endpoint["active"]:
            raise c.Rejected("endpoint_retired", "合作服务已停用")
        live[subnet["gateway"]]["rules"].append(
            {**grant, "target": endpoint["target"], "revision": endpoint["revision"]},
        )
    for bundle in live.values():
        policy.check_rules(bundle["rules"], bundle["segments"])
    spec = {
        "note": request["note"],
        "from": request["from"],
        "until": request["until"],
        "gateways": live,
    }
    tx.run(
        "INSERT INTO release(code,recorded_at,digest,note,spec) VALUES (?,?,?,?,?)",
        (name, tx.now, fingerprint, request["note"], c.dump(spec)),
    )
    ledger.write(tx, "release_frozen", name, {"targets": request["targets"], "digest": fingerprint})
    return release_view(release_record(tx, name))


def check_live_inventory(tx: Tx, gateway: str, proposed: dict) -> None:
    if proposed["segments"] != inventory.gateway_segments(tx, gateway):
        raise c.Rejected("inventory_changed", "网关网段目录已变更，请重新准备发布")
    for grant in proposed["rules"]:
        endpoint = inventory.endpoint_record(tx, grant["endpoint"])
        if not endpoint["active"] or endpoint["selected"] != grant["revision"]:
            raise c.Rejected("inventory_changed", "允许服务的版本已变化，请重新准备发布")


def plan_view(item) -> dict:
    return {key: item[key] for key in (
        "gateway", "generation", "parent", "release", "state", "digest", "planned_at", "applied_at", "settled_at", "review_id",
    )}


def schedule(tx: Tx, name: str, targets: list[str] | None = None) -> dict:
    spec = unpack(release_record(tx, name)["spec"])
    if tx.now >= spec["until"]:
        raise c.Rejected("release_expired", "发布计划已经超期")
    selected = sorted(targets if targets is not None else spec["gateways"])
    roster = []
    for code in selected:
        if code not in spec["gateways"]:
            raise c.Rejected("outside_release", "网关不在发布计划范围")
        gateway = inventory.gateway_record(tx, code)
        if not gateway["active"]:
            raise c.Rejected("gateway_retired", "待部署网关已停用")
        old = tx.one("SELECT * FROM deployment WHERE gateway=? AND release=? ORDER BY generation DESC LIMIT 1",
                     (code, name))
        if old:
            if old["state"] in {"pending", "applied"}:
                roster.append({**plan_view(old), "reused": True})
                continue
            raise c.Rejected("release_already_settled", "该计划已结束或遭拒，请用新编号重新准备")
        if tx.one("SELECT 1 FROM deployment WHERE gateway=? AND state='pending'", (code,)):
            raise c.Rejected("gateway_pending", "网关还有待确认的发布计划")
        from .review import require_current
        approval = require_current(tx, name, code)
        bundle = spec["gateways"][code]
        check_live_inventory(tx, code, bundle)
        last = tx.one("SELECT coalesce(max(generation),0) AS n FROM deployment WHERE gateway=?", (code,))["n"]
        generation = c.seq(last + 1)
        manifest = policy.manifest({
            "gateway": code, "release": name, "generation": generation,
            "parent": gateway["active_plan"] or 0, "created_at": tx.now,
            "from": spec["from"], "until": spec["until"], **bundle,
        })
        digest = c.digest(manifest)
        tx.run(
            "INSERT INTO deployment(gateway,generation,parent,release,planned_at,body,digest,review_id,state) "
            "VALUES (?,?,?,?,?,?,?,?,'pending')",
            (code, generation, manifest["parent"], name, tx.now, c.dump(manifest), digest, approval["id"]),
        )
        ledger.write(tx, "delivery_scheduled", code, {"release": name, "generation": generation, "digest": digest})
        roster.append({**plan_view(deployment(tx, code, generation)), "reused": False})
    return {"release": name, "deliveries": roster}


def packet(tx: Tx, code: str, generation: int, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = deployment(tx, code, generation)
    if row is None:
        raise c.missing("发布代际")
    if row["state"] not in {"pending", "applied"}:
        raise c.Rejected("deployment_settled", "该代际已关闭或遭拒")
    body = unpack(row["body"])
    return wire.send({"kind": "manifest", "manifest": body, "digest": row["digest"]}, "controller", key)


def latest(tx: Tx, code: str) -> dict:
    state = inventory.gateway_record(tx, code)
    rows = tx.rows("SELECT * FROM deployment WHERE gateway=? AND state IN ('pending','applied') ORDER BY generation",
                   (code,))
    return {
        "gateway": code, "needs_reconcile": bool(state["reconcile"]),
        "deployments": [
            {**plan_view(row), "in_window": (
                unpack(row["body"])["from"] <= tx.now < unpack(row["body"])["until"]
            )} for row in rows
        ],
    }


def acknowledge(tx: Tx, gateway, message: dict) -> dict:
    code = gateway["code"]
    row = deployment(tx, code, message["generation"])
    if row is None or row["state"] != "pending":
        raise c.Rejected("not_pending", "没有对应待确认的发布代际")
    if not hmac.compare_digest(row["digest"], message["digest"]):
        raise c.Rejected("manifest_mismatch", "确认的策略摘要与原下发不同")
    claimed = message["at"]
    if claimed < row["planned_at"] or message["parent"] != (gateway["active_plan"] or 0):
        raise c.Rejected("bad_ack_order", "确认时间或父代际与已确认历史冲突")
    if message["parent"] != row["parent"]:
        raise c.Rejected("bad_ack_order", "确认引用的父代际与下发记录不同")
    if message["result"] == "rejected":
        tx.run("UPDATE deployment SET state='rejected',settled_at=?,receipt_sequence=? WHERE gateway=? AND generation=?",
               (claimed, message["sequence"], code, row["generation"]))
        ledger.write(tx, "delivery_rejected", code, {"generation": row["generation"], "reason": message["reason"]})
        return {"state": "rejected", "generation": row["generation"]}
    body = unpack(row["body"])
    if claimed >= body["until"]:
        raise c.Rejected("late_ack", "策略应用时已超期")
    if gateway["active_plan"] is not None:
        tx.run("UPDATE deployment SET state='closed',settled_at=? WHERE gateway=? AND generation=?",
               (claimed, code, gateway["active_plan"]))
    tx.run("UPDATE deployment SET state='applied',applied_at=?,receipt_sequence=? WHERE gateway=? AND generation=?",
           (claimed, message["sequence"], code, row["generation"]))
    tx.run("UPDATE gateway SET active_plan=?,reconcile=0 WHERE code=?", (row["generation"], code))
    ledger.write(tx, "delivery_applied", code, {"generation": row["generation"], "applied_at": claimed})
    return {"state": "applied", "generation": row["generation"]}
