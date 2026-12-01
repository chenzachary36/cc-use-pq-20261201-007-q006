from __future__ import annotations

import hmac
import ipaddress

from .. import codec as c
from .. import policy, wire
from ..storage import Tx, unpack
from . import ledger

MAX_SEGMENTS = 100


def gateway_record(tx: Tx, code: str):
    row = tx.one("SELECT * FROM gateway WHERE code=?", (code,))
    if row is None:
        raise c.missing("网关")
    return row


def verified_gateway(tx: Tx, code: str, key: bytes):
    row = gateway_record(tx, code)
    if not hmac.compare_digest(row["key_id"], wire.key_id(key, code)):
        raise c.Rejected("wrong_key", "密钥与登记网关不匹配")
    return row


def gateway_view(row) -> dict:
    return {key: row[key] for key in ("code", "site", "label", "active", "active_plan", "stream_head", "reconcile")}


def register_gateway(tx: Tx, raw: dict, key: bytes) -> dict:
    data = c.object_of(raw, {"code": c.identifier, "site": c.identifier, "label": c.text(80)})
    code, site, label = data["code"], data["site"], data["label"]
    marker = wire.key_id(key, code)
    current = tx.one("SELECT * FROM gateway WHERE code=?", (code,))
    if current:
        if (current["site"], current["label"], current["key_id"]) != (site, label, marker):
            raise c.Rejected("gateway_conflict", "网关编号已有不同登记")
        return gateway_view(current)
    scope = wire.key_scope(key)
    if tx.one("SELECT 1 FROM gateway WHERE key_scope=?", (scope,)):
        raise c.Rejected("key_in_use", "现有网关已使用此密钥，须生成独立密钥")
    tx.run("INSERT INTO gateway(code,site,label,key_id,key_scope) VALUES (?,?,?,?,?)", (code, site, label, marker, scope))
    ledger.write(tx, "gateway_registered", code, {"site": site})
    return gateway_view(gateway_record(tx, code))


def segment_record(tx: Tx, code: str):
    segment = tx.one("SELECT * FROM segment WHERE code=?", (code,))
    if segment is None:
        raise c.missing("实训网段")
    return segment


def gateway_segments(tx: Tx, code: str) -> list[dict]:
    return [{"code": row["code"], "cidr": row["cidr"], "access": row["access"]} for row in tx.rows(
        "SELECT code,cidr,access FROM segment WHERE gateway=? AND active=1 ORDER BY code", (code,),
    )]


def register_segment(tx: Tx, raw: dict) -> dict:
    item = c.object_of(raw, {
        "code": c.identifier, "gateway": c.identifier, "cidr": c.network,
        "label": c.text(80), "access": c.Optional(c.nullable(c.identifier), None),
    })
    parent = gateway_record(tx, item["gateway"])
    if not parent["active"]:
        raise c.Rejected("gateway_retired", "停用网关不能加入网段")
    row = tx.one("SELECT * FROM segment WHERE code=?", (item["code"],))
    if row:
        differing = {name for name, value in item.items() if row[name] != value}
        if not differing:
            return dict(row)
        # 接入归属是可以在原地址上补登记的分组信息：兼容旧布局时只改归属。
        if differing == {"access"}:
            tx.run("UPDATE segment SET access=? WHERE code=?", (item["access"], item["code"]))
            ledger.write(tx, "segment_access_changed", item["code"], {
                "gateway": item["gateway"], "prior": row["access"], "access": item["access"],
            })
            return dict(segment_record(tx, item["code"]))
        raise c.Rejected("segment_conflict", "网段编号已有不同登记，需使用独立新编号")
    existing = gateway_segments(tx, item["gateway"])
    if len(existing) >= MAX_SEGMENTS:
        raise c.Rejected("capacity", "网关登记的活动网段达到上限")
    proposed = ipaddress.ip_network(item["cidr"])
    for entry in existing:
        if not proposed.overlaps(ipaddress.ip_network(entry["cidr"])):
            continue
        # 同一网关内，只有登记了不同接入归属的网段才可共享地址。
        if item["access"] is None or entry["access"] is None or item["access"] == entry["access"]:
            raise c.Rejected("overlapping_segments", "同一网关的网段不能重叠")
    tx.run("INSERT INTO segment(code,gateway,cidr,label,access) VALUES (?,?,?,?,?)",
           (item["code"], item["gateway"], item["cidr"], item["label"], item["access"]))
    ledger.write(tx, "segment_registered", item["code"], {
        "gateway": item["gateway"], "cidr": item["cidr"], "access": item["access"],
    })
    return dict(segment_record(tx, item["code"]))


def endpoint_record(tx: Tx, code: str):
    row = tx.one("SELECT * FROM endpoint WHERE code=?", (code,))
    if row is None:
        raise c.missing("合作服务")
    return row


def endpoint_view(tx: Tx, row) -> dict:
    info = tx.one("SELECT fields FROM destination WHERE endpoint=? AND revision=?", (row["code"], row["selected"]))
    return {
        "code": row["code"], "label": row["label"], "active": bool(row["active"]),
        "revision": row["selected"], "target": unpack(info["fields"]),
    }


def register_endpoint(tx: Tx, raw: dict) -> dict:
    item = c.object_of(raw, {
        "code": c.identifier, "label": c.text(100), "target": policy.destination,
        "expected": c.integer(0, c.MAX_INT),
    })
    code = item["code"]
    current = tx.one("SELECT * FROM endpoint WHERE code=?", (code,))
    if current:
        details = endpoint_view(tx, current)
        if not details["active"]:
            raise c.Rejected("endpoint_retired", "已停用服务不能修改或复活")
        if details["target"] == item["target"] and details["label"] == item["label"]:
            return details
        if current["selected"] != item["expected"]:
            raise c.Rejected("revision_conflict", "目录已被其他操作更新")
        revision = c.seq(current["selected"] + 1)
        tx.run("UPDATE endpoint SET label=?, selected=? WHERE code=?", (item["label"], revision, code))
    else:
        if item["expected"]:
            raise c.Rejected("revision_conflict", "首次登记的期望版本必须为零")
        revision = 1
        tx.run("INSERT INTO endpoint(code,label,selected) VALUES (?,?,?)", (code, item["label"], revision))
    tx.run("INSERT INTO destination(endpoint,revision,fields) VALUES (?,?,?)", (code, revision, c.dump(item["target"])))
    ledger.write(tx, "endpoint_revision", code, {"revision": revision})
    return endpoint_view(tx, endpoint_record(tx, code))


def referenced(tx: Tx, attribute: str, code: str) -> bool:
    plans = tx.rows("SELECT state, body FROM deployment WHERE state IN ('pending','applied')")
    for plan in plans:
        body = unpack(plan["body"])
        if plan["state"] == "applied" and body["until"] <= tx.now:
            continue
        if any(grant[attribute] == code for grant in body["rules"]):
            return True
    return False


def retire(tx: Tx, kind: str, code: str) -> dict:
    table = {"gateway": gateway_record, "segment": segment_record, "endpoint": endpoint_record}
    c.choice(*table)(kind)
    code = c.identifier(code)
    row = table[kind](tx, code)
    if row["active"]:
        if kind == "gateway":
            used = tx.one("SELECT 1 FROM deployment WHERE gateway=? AND state='pending'", (code,))
            if used is None and row["active_plan"] is not None:
                plan = tx.one("SELECT body FROM deployment WHERE gateway=? AND generation=?", (code, row["active_plan"]))
                used = unpack(plan["body"])["until"] > tx.now
        else:
            used = referenced(tx, kind, code)
        if used:
            raise c.Rejected("still_in_use", "对象仍被活动或待确认策略使用，请先替换策略并确认")
        tx.run(f"UPDATE {kind} SET active=0 WHERE code=?", (code,))
        ledger.write(tx, kind + "_retired", code, {})
    return {"code": code, "state": "retired"}


def overview(tx: Tx, site: str | None, after: str, limit: int) -> dict:
    where, params = ("code>?", (after,)) if site is None else ("code>? AND site=?", (after, site))
    rows = tx.rows("SELECT * FROM gateway WHERE " + where + " ORDER BY code LIMIT ?", (*params, limit + 1))
    result = []
    for row in rows[:limit]:
        scope = gateway_view(row)
        scope["segments"] = gateway_segments(tx, row["code"])
        pending = tx.one("SELECT generation FROM deployment WHERE gateway=? AND state='pending'", (row["code"],))
        scope["pending"] = pending["generation"] if pending else None
        result.append(scope)
    return {"gateways": result, "next": result[-1]["code"] if len(rows) > limit else None}
