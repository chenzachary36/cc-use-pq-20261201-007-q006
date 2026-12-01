from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
from pathlib import Path

from . import codec as c

FORMAT = 1
KEY_SIZE = 32
ROLES = {"controller", "gateway"}


def make_key(path: Path) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(secrets.token_bytes(KEY_SIZE))
        out.flush()
        os.fsync(out.fileno())


def read_key(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise c.Rejected("key_permissions", "密钥需要保存在仅所有者可读写的普通文件")
        value = source.read(KEY_SIZE + 1)
    if len(value) != KEY_SIZE:
        raise c.Rejected("key_length", "密钥长度不符")
    return value


def key_id(key: bytes, gateway: str) -> str:
    c.identifier(gateway)
    return hmac.new(key, ("campusguard:gateway:" + gateway).encode(), hashlib.sha256).hexdigest()


def key_scope(key: bytes) -> str:
    return hmac.new(key, b"campusguard:exclusive-key", hashlib.sha256).hexdigest()


def compute_tag(payload: dict, role: str, key: bytes) -> str:
    if role not in ROLES:
        raise ValueError("无法识别通讯方向")
    material = f"campusguard:v{FORMAT}:{role}".encode() + b"\0" + c.canonical(payload)
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def send(payload: dict, role: str, key: bytes) -> dict:
    return {"format": FORMAT, "payload": payload, "tag": compute_tag(payload, role, key)}


def receive(message: object, role: str, key: bytes) -> dict:
    def object_payload(value):
        if type(value) is not dict:
            raise c.bad("报文需要对象正文")
        return value

    envelope = c.object_of(
        message,
        {"format": c.integer(FORMAT, FORMAT), "payload": object_payload, "tag": c.hexdigest},
    )
    required = compute_tag(envelope["payload"], role, key)
    if not hmac.compare_digest(envelope["tag"], required):
        raise c.Rejected("bad_signature", "无法核验报文的签名")
    return envelope["payload"]


def bounded_batch(messages: object, *, limit: int = 100) -> list[dict]:
    if type(messages) is not list or not 1 <= len(messages) <= limit:
        raise c.bad(f"每次上传须包含 1 至 {limit} 份报文")
    if any(type(message) is not dict for message in messages):
        raise c.bad("报文须为对象")
    return messages
