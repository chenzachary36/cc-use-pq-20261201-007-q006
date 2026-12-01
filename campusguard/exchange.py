from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Callable

from . import codec as c, wire
from .control import evidence, releases
from .gateway import delivery
from .storage import Storage


def read_regular(path: Path):
    bits = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, bits), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise c.Rejected("exchange_file", "转运报文须为普通文件")
        return c.parse(source.read(c.MAX_JSON + 1))


def ensure_directory(root: Path) -> None:
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise c.Rejected("exchange_folder", "交换目录需要真实目录")


def exact_collision(path: Path, item: dict) -> None:
    if c.canonical(item) != c.canonical(read_regular(path)):
        raise c.Rejected("exchange_collision", "同一交换名称下已保存不同报文")


def atomic_put(directory: Path, name: str, body: dict) -> dict:
    ensure_directory(directory)
    path = directory / name
    if path.exists():
        exact_collision(path, body)
        return {"path": str(path), "created": False}
    content = c.canonical(body)
    if len(content) > c.MAX_JSON:
        raise c.Rejected("exchange_size", "交换文件正文超过上限")
    fd, temporary = tempfile.mkstemp(prefix=".exchange-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(content + b"\n")
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            exact_collision(path, body)
            return {"path": str(path), "created": False}
        return {"path": str(path), "created": True}
    finally:
        os.unlink(temporary)


def filename(kind: str, code: str, *spans: int) -> str:
    c.identifier(code)
    parts = [kind, code, *(str(c.seq(number)) for number in spans)]
    return ".".join(parts) + ".json"


def check_name(path: Path, expected: str) -> None:
    if path.name != expected:
        raise c.Rejected("exchange_name", "报文文件名与签名范围或顺序不匹配")


def inbound_plan(store: Storage, path: Path, key: bytes, now: int, *, refuse: bool) -> dict:
    item = read_regular(path)
    body, _ = delivery.manifest_packet(item, key)
    check_name(path, filename("plan", body["gateway"], body["generation"]))
    with store.transact(now) as tx:
        return delivery.apply(tx, item, key, refuse=refuse)


def outbound_plan(store: Storage, directory: Path, key: bytes, now: int, code: str, generation: int) -> dict:
    with store.transact(now, writable=False) as tx:
        item = releases.packet(tx, code, generation, key)
    return atomic_put(directory, filename("plan", code, generation), item)


def bounds(packets: list[dict], key: bytes, gateway: str, role: str, extract: Callable) -> tuple[int, int]:
    sequence_numbers = []
    for signed in packets:
        body = wire.receive(signed, role, key)
        if body.get("gateway") != gateway:
            raise c.Rejected("wrong_gateway", "转包中存在其他网关的报文")
        sequence_numbers.extend(extract(body))
    return contiguous(sequence_numbers)


def contiguous(ids: list[int]) -> tuple[int, int]:
    if not ids or any(type(value) is not int for value in ids):
        raise c.bad("转包序号无效")
    first, last = ids[0], ids[-1]
    c.seq(first)
    c.seq(last)
    if any(value != first + offset for offset, value in enumerate(ids)):
        raise c.Rejected("exchange_gap", "同一转包的序号需要按升序连续排列")
    return first, last


def outbound_observations(store: Storage, directory: Path, key: bytes, now: int, limit: int) -> dict:
    with store.transact(now, writable=False) as tx:
        result = delivery.outbox(tx, key, limit)
    packets = result["packets"]
    if not packets:
        return {"path": None, "count": 0, "more": False}
    code = result["gateway"]
    first, last = bounds(packets, key, code, "gateway", lambda item: [item.get("sequence")])
    body = {"gateway": code, "packets": packets}
    saved = atomic_put(directory, filename("upload", code, first, last), body)
    return {**saved, "count": len(packets), "first": first, "last": last, "more": result["more"]}


def inbound_observations(store: Storage, path: Path, directory: Path, key: bytes, now: int) -> dict:
    imported = c.object_of(read_regular(path), {"gateway": c.identifier, "packets": wire.bounded_batch})
    packets = imported["packets"]
    code = imported["gateway"]
    first, last = bounds(packets, key, code, "gateway", lambda item: [item.get("sequence")])
    check_name(path, filename("upload", code, first, last))
    with store.transact(now) as tx:
        result = evidence.receive_batch(tx, code, packets, key)
    saved = atomic_put(directory, filename("confirm", code, first, last), result["confirmation"])
    return {**saved, "count": len(packets), "replayed": sum(row["replayed"] for row in result["receipts"])}


def inbound_confirmation(store: Storage, path: Path, key: bytes, now: int) -> dict:
    message = read_regular(path)
    raw = wire.receive(message, "controller", key)
    data = c.object_of(raw, {
        "gateway": c.identifier, "kind": c.choice("upload_confirmation"),
        "receipts": c.many(delivery.receipt_item, 1, delivery.MAX_EXPORT),
    })
    first, last = contiguous([row["sequence"] for row in data["receipts"]])
    check_name(path, filename("confirm", data["gateway"], first, last))
    with store.transact(now) as tx:
        return delivery.synchronize(tx, message, key)
