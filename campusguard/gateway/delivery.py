from __future__ import annotations

import hmac

from .. import codec as c, policy, wire
from ..storage import Tx, unpack

MAX_PENDING = 5000
MAX_EXPORT = 100


def appliance(tx: Tx):
    row = tx.one("SELECT * FROM appliance WHERE id=1")
    if row is None:
        raise c.Rejected("not_enrolled", "网关未登记")
    return row


def verify_appliance(tx: Tx, key: bytes):
    row = appliance(tx)
    if not hmac.compare_digest(row["key_id"], wire.key_id(key, row["code"])):
        raise c.Rejected("wrong_key", "密钥与本地网关不匹配")
    return row


def view(row) -> dict:
    return {item: row[item] for item in ("code", "generation", "stream_head", "acknowledged", "hold")}


def enroll(tx: Tx, code: str, key: bytes) -> dict:
    marker = wire.key_id(key, code)
    existing = tx.one("SELECT * FROM appliance WHERE id=1")
    if existing:
        if existing["code"] != code or not hmac.compare_digest(existing["key_id"], marker):
            raise c.Rejected("enrollment_conflict", "已登记为不同的网关")
        return view(existing)
    tx.run("INSERT INTO appliance(id,code,key_id) VALUES (1,?,?)", (code, marker))
    return view(appliance(tx))


def append(tx: Tx, node, key: bytes, kind: str, fields: dict) -> dict:
    capacity = MAX_PENDING + int(kind == "heartbeat" and fields.get("state") == "local_hold")
    if node["stream_head"] - node["acknowledged"] >= capacity:
        raise c.Rejected("outbox_full", "本地报文待上传已满，请先同步")
    sequence = c.seq(node["stream_head"] + 1)
    packet = {"kind": kind, "gateway": node["code"], "sequence": sequence, "at": tx.now, **fields}
    envelope = wire.send(packet, "gateway", key)
    tx.run("INSERT INTO outbox VALUES (?,?,?,?,?)", (sequence, kind, tx.now, c.dump(envelope), c.digest(envelope)))
    tx.run("UPDATE appliance SET stream_head=? WHERE id=1", (sequence,))
    return envelope


def manifest_packet(message, key: bytes) -> tuple[dict, str]:
    signed = wire.receive(message, "controller", key)
    packet = c.object_of(signed, {"kind": c.choice("manifest"), "manifest": policy.manifest, "digest": c.hexdigest})
    body = packet["manifest"]
    if c.canonical(packet) != c.canonical(signed) or not hmac.compare_digest(c.digest(body), packet["digest"]):
        raise c.Rejected("manifest_mismatch", "策略内容与随附摘要不一致")
    return body, packet["digest"]


def current(tx: Tx, node):
    if node["generation"] == 0:
        return None
    return tx.one("SELECT * FROM installed WHERE generation=?", (node["generation"],))


def apply(tx: Tx, signed, key: bytes, *, refuse: bool = False) -> dict:
    node = verify_appliance(tx, key)
    body, fingerprint = manifest_packet(signed, key)
    if body["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "策略不属于该网关")
    generation = body["generation"]
    old = tx.one("SELECT * FROM installed WHERE generation=?", (generation,))
    failed = tx.one("SELECT * FROM refusal WHERE generation=?", (generation,))
    if old or failed:
        previous = old or failed
        if previous["digest"] != fingerprint:
            raise c.Rejected("generation_conflict", "该代际已经收到不同策略内容")
        return {
            "generation": generation, "result": "applied" if old else "rejected",
            "replayed": True, "current_generation": node["generation"],
        }
    if body["created_at"] > tx.now:
        raise c.Rejected("manifest_in_future", "策略的签发时间晚于本机当前时间")
    if body["parent"] != node["generation"] or generation <= node["generation"]:
        raise c.Rejected("parent_mismatch", "策略不衔接本机已经应用的代际")
    newest_refusal = tx.one("SELECT coalesce(max(generation),0) as n FROM refusal")["n"]
    if generation < newest_refusal:
        raise c.Rejected("generation_regression", "网关已有更新的交付裁决")
    expired = tx.now >= body["until"]
    allowed = not refuse and not expired
    if allowed:
        result, reason = "applied", "installed"
        tx.run("INSERT INTO installed VALUES (?,?,?,?,?)",
               (generation, body["parent"], c.dump(body), fingerprint, tx.now))
        tx.run("UPDATE appliance SET generation=?,hold=0 WHERE id=1", (generation,))
    else:
        result, reason = "rejected", "operator_refusal" if refuse else "expired"
        tx.run("INSERT INTO refusal VALUES (?,?,?,?)", (generation, fingerprint, reason, tx.now))
    ack = append(tx, node, key, "ack", {
        "generation": generation, "parent": body["parent"], "digest": fingerprint,
        "result": result, "reason": reason,
    })
    return {
        "generation": generation, "result": result, "replayed": False,
        "current_generation": generation if allowed else node["generation"], "outbox_sequence": ack["payload"]["sequence"],
    }


def outbox(tx: Tx, key: bytes, limit: int) -> dict:
    node = verify_appliance(tx, key)
    queued = tx.rows("SELECT envelope,sequence FROM outbox ORDER BY sequence LIMIT ?", (limit + 1,))
    sent = [unpack(row["envelope"]) for row in queued[:limit]]
    return {"gateway": node["code"], "after": node["acknowledged"], "packets": sent, "more": len(queued) > limit}


def receipt_item(value):
    return c.object_of(value, {"sequence": c.seq, "fingerprint": c.hexdigest})


def synchronize(tx: Tx, signed, key: bytes) -> dict:
    node = verify_appliance(tx, key)
    envelope = wire.receive(signed, "controller", key)
    batch = c.object_of(envelope, {
        "kind": c.choice("upload_confirmation"), "gateway": c.identifier,
        "receipts": c.many(receipt_item, 1, MAX_EXPORT, distinct=True),
    })
    if batch["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "收录凭证不属于此网关")
    confirmed = node["acknowledged"]
    for item in batch["receipts"]:
        sequence = item["sequence"]
        if sequence <= confirmed:
            continue
        if sequence != confirmed + 1:
            raise c.Rejected("confirmation_gap", "收录凭证未覆盖前面的待同步报文")
        expected = tx.one("SELECT fingerprint FROM outbox WHERE sequence=?", (sequence,))
        if expected is None or not hmac.compare_digest(expected["fingerprint"], item["fingerprint"]):
            raise c.Rejected("confirmation_mismatch", "收录凭证与本地报文内容不匹配")
        confirmed = sequence
    tx.run("DELETE FROM outbox WHERE sequence<=?", (confirmed,))
    tx.run("UPDATE appliance SET acknowledged=? WHERE id=1", (confirmed,))
    return {"gateway": node["code"], "acknowledged": confirmed, "remaining": node["stream_head"] - confirmed}
