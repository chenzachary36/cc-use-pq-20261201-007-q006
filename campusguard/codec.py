from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable

MAX_INT = 2 ** 53 - 1
MAX_JSON = 8 * 1024 * 1024
MAX_STAMP = 253_402_300_799
SLUG = re.compile(r"[a-z][a-z0-9-]{1,39}", re.ASCII)
HEX = re.compile(r"[a-f0-9]{64}", re.ASCII)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


class Rejected(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code

    def payload(self) -> dict:
        return {"error": {"code": self.code, "message": str(self)}}


def bad(message: str) -> Rejected:
    return Rejected("invalid_input", message)


def missing(label: str) -> Rejected:
    return Rejected("not_found", f"找不到{label}")


def assert_that(condition, code: str, message: str) -> None:
    if not condition:
        raise Rejected(code, message)


def unique_members(items: list[tuple[str, object]]) -> dict:
    answer = {}
    for field, value in items:
        if field in answer:
            raise bad("JSON 字段重复")
        answer[field] = value
    return answer


def reject_number(_value: str):
    raise bad("此协议只接受整数")


def parse(raw: bytes):
    if len(raw) > MAX_JSON:
        raise bad("JSON 超出大小限制")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_members,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise bad("需要有效的 UTF-8 JSON") from None


def canonical(value) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise bad("值无法表示为 UTF-8 JSON") from None


def dump(value) -> str:
    return canonical(value).decode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


@dataclass(frozen=True)
class Optional:
    parse: Callable
    default: object


def object_of(value, schema: dict) -> dict:
    if type(value) is not dict:
        raise bad("需要一个 JSON 对象")
    if set(value) - set(schema):
        raise bad("包含未定义字段")
    result = {}
    for name, validator in schema.items():
        optional = isinstance(validator, Optional)
        if name not in value:
            if not optional:
                raise bad(f"缺少字段 {name}")
            result[name] = validator.default
            continue
        parser = validator.parse if optional else validator
        try:
            result[name] = parser(value[name])
        except Rejected as error:
            raise bad(f"{name}：{error}") from None
    return result


def identifier(value):
    if type(value) is not str or not SLUG.fullmatch(value):
        raise bad("编号须为小写字母、数字或连字符，且以字母开头")
    return value


def hexdigest(value):
    if type(value) is not str or not HEX.fullmatch(value):
        raise bad("摘要须为 64 个小写十六进制字符")
    return value


def integer(lo: int, hi: int):
    def validate(value):
        if type(value) is not int or not lo <= value <= hi:
            raise bad(f"值须为 {lo} 至 {hi} 之间的整数")
        return value
    return validate


stamp = integer(0, MAX_STAMP)
seq = integer(1, MAX_INT)
port = integer(1, 65_535)


def text(limit: int):
    def validate(value):
        if type(value) is not str:
            raise bad("需要字符串")
        normalized = unicodedata.normalize("NFC", value.strip())
        if not 1 <= len(normalized) <= limit:
            raise bad(f"长度须为 1 至 {limit}")
        if any(unicodedata.category(char).startswith("C") for char in normalized):
            raise bad("文本包含控制字符")
        return normalized
    return validate


def boolean(value):
    if type(value) is not bool:
        raise bad("需要布尔值")
    return value


def choice(*values):
    def validate(value):
        if type(value) is not str or value not in values:
            raise bad("取值不在允许范围")
        return value
    return validate


def many(item, lo: int, hi: int, *, distinct=False):
    def validate(value):
        if type(value) is not list or not lo <= len(value) <= hi:
            raise bad(f"需要 {lo} 至 {hi} 项")
        checked = []
        keys = set()
        for index, row in enumerate(value):
            try:
                record = item(row)
            except Rejected as exc:
                raise bad(f"第 {index + 1} 项：{exc}") from None
            if distinct:
                key = canonical(record)
                if key in keys:
                    raise bad("列表内容重复")
                keys.add(key)
            checked.append(record)
        return checked
    return validate


def host(value):
    if type(value) is not str or len(value) > 253 or not value.isascii():
        raise bad("需要有效的 DNS 主机名")
    labels = value.lower().rstrip(".").split(".")
    if value.endswith("..") or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
        raise bad("需要完整 DNS 主机名")
    if labels[-1].isdigit():
        raise bad("主机名不能用 IP 地址替代")
    return ".".join(labels)


def usable(address) -> bool:
    return not (
        address.is_multicast or address.is_unspecified or address.is_loopback
        or address.is_link_local or getattr(address, "ipv4_mapped", None)
    )


def ip(value):
    if type(value) is not str or "%" in value:
        raise bad("需要无接口后缀的 IP 地址")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise bad("IP 地址无效") from None
    if not usable(address):
        raise bad("IP 地址属于保留通讯范围")
    return str(address)


def network(value):
    if type(value) is not str or "%" in value or "/" not in value:
        raise bad("需要规范的 CIDR 网段")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise bad("网段无效或包含主机位") from None
    lower = 16 if net.version == 4 else 48
    if net.prefixlen < lower or not usable(net.network_address) or not usable(net[-1]):
        raise bad("网段超出允许的实验网络范围")
    return str(net)


def nullable(parser):
    def validate(value):
        return None if value is None else parser(value)
    return validate


def span(start: int, end: int, *, maximum: int) -> None:
    if not start < end <= start + maximum:
        raise bad("时间窗口为空、先后错误或超出允许长度")
