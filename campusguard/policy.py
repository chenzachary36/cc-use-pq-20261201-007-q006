from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import codec as c

DAY = 86_400
RULE_WINDOW = 31 * DAY
TTL_MAX = 7 * DAY
MAX_RULES = 160


def destination(value):
    fields = c.object_of(value, {
        "host": c.host,
        "addresses": c.many(c.ip, 1, 24, distinct=True),
        "ports": c.many(c.port, 1, 12, distinct=True),
        "pins": c.many(c.hexdigest, 1, 8, distinct=True),
    })
    return {**fields, **{key: sorted(fields[key]) for key in ("addresses", "ports", "pins")}}


def segment(value):
    return c.object_of(value, {
        "code": c.identifier,
        "cidr": c.network,
        "access": c.Optional(c.nullable(c.identifier), None),
    })


def window(value):
    result = c.object_of(value, {
        "segment": c.identifier,
        "endpoint": c.identifier,
        "from": c.stamp,
        "until": c.stamp,
    })
    c.span(result["from"], result["until"], maximum=RULE_WINDOW)
    return result


def rule(value):
    result = c.object_of(value, {
        "segment": c.identifier,
        "endpoint": c.identifier,
        "from": c.stamp,
        "until": c.stamp,
        "revision": c.seq,
        "target": destination,
    })
    c.span(result["from"], result["until"], maximum=RULE_WINDOW)
    return result


def training_request(value):
    result = c.object_of(value, {
        "release": c.identifier,
        "note": c.text(180),
        "targets": c.many(c.identifier, 1, 24, distinct=True),
        "from": c.stamp,
        "until": c.stamp,
        "grants": c.many(window, 0, MAX_RULES, distinct=True),
    })
    c.span(result["from"], result["until"], maximum=TTL_MAX)
    for grant in result["grants"]:
        if not result["from"] <= grant["from"] < grant["until"] <= result["until"]:
            raise c.bad("课程许可超出下发策略期限")
    return result


def sorted_rules(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda x: (x["segment"], x["endpoint"], x["from"], x["until"]))


def check_rules(rules: list[dict], segments: list[dict] | None = None) -> None:
    previous = None
    for grant in sorted_rules(rules):
        scope = (grant["segment"], grant["endpoint"])
        if previous and previous[:2] == scope and previous[2] > grant["from"]:
            raise c.Rejected("overlapping_grants", "同网段、同服务的课期重叠")
        previous = (*scope, grant["until"])
    access_by_segment = {row["code"]: row.get("access") for row in (segments or [])}
    by_segment = {}
    for grant in rules:
        by_segment.setdefault(grant["segment"], []).append(grant)
    for entries in by_segment.values():
        for index, left in enumerate(entries):
            for right in entries[index + 1:]:
                if left["endpoint"] == right["endpoint"]:
                    continue
                if left["until"] <= right["from"] or right["until"] <= left["from"]:
                    continue
                first, second = left["target"], right["target"]
                if first["host"] != second["host"]:
                    continue
                if not (set(first["addresses"]) & set(second["addresses"])
                        and set(first["ports"]) & set(second["ports"])):
                    continue
                # 只有分属不同登记接入归属的网段，才能靠隔离证据区分同一目的端。
                if segments is not None and left["segment"] != right["segment"]:
                    left_access = access_by_segment.get(left["segment"])
                    right_access = access_by_segment.get(right["segment"])
                    if left_access is not None and right_access is not None and left_access != right_access:
                        continue
                raise c.Rejected("ambiguous_destination", "同一课期的服务主机、地址和端口无法唯一归属")


def check_segments(segments: list[dict]) -> None:
    ids = set()
    networks = []
    for subnet in segments:
        if subnet["code"] in ids:
            raise c.bad("网段编号重复")
        ids.add(subnet["code"])
        target = ipaddress.ip_network(subnet["cidr"])
        access = subnet.get("access")
        networks.append((target, access))
    for index, (target, access) in enumerate(networks):
        for other, other_access in networks[index + 1:]:
            if not target.overlaps(other):
                continue
            # 只有登记在册且彼此不同的接入归属，才允许共用同一段地址。
            if access is None or other_access is None or access == other_access:
                raise c.Rejected("overlapping_segments", "同一网段的地址只能归属于同一接入分组")


def manifest(value):
    body = c.object_of(value, {
        "gateway": c.identifier,
        "release": c.identifier,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "created_at": c.stamp,
        "from": c.stamp,
        "until": c.stamp,
        "segments": c.many(segment, 0, 100),
        "rules": c.many(rule, 0, MAX_RULES),
    })
    c.span(body["from"], body["until"], maximum=TTL_MAX)
    if body["parent"] >= body["generation"] or body["created_at"] >= body["until"]:
        raise c.bad("策略代际或签发时间无效")
    check_segments(body["segments"])
    ids = {row["code"] for row in body["segments"]}
    for grant in body["rules"]:
        if grant["segment"] not in ids:
            raise c.bad("课程许可引用其他网关的网段")
        if not body["from"] <= grant["from"] < grant["until"] <= body["until"]:
            raise c.bad("课程许可超出策略时间范围")
    check_rules(body["rules"], body["segments"])
    body["segments"].sort(key=lambda row: row["code"])
    body["rules"] = sorted_rules(body["rules"])
    return body


def flow(value):
    result = c.object_of(value, {
        "source": c.ip,
        "address": c.ip,
        "port": c.port,
        "host": c.Optional(c.nullable(c.host), None),
        "transport": c.choice("tls", "tcp", "udp"),
        "tls_verified": c.Optional(c.boolean, False),
        "pin": c.Optional(c.nullable(c.hexdigest), None),
        "access": c.Optional(c.nullable(c.identifier), None),
    })
    if "access" not in value:
        # 旧采集端不带接入归属；缺省保留为“未提供”，便于之后复核当时的范围。
        result.pop("access")
    return result


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    segment: str | None = None
    endpoint: str | None = None
    revision: int | None = None
    access: str | None = None
    attribution: str | None = None

    @property
    def pending(self) -> bool:
        return self.reason == "attribution_unresolved"

    def payload(self) -> dict:
        return {
            "allow": self.allow, "reason": self.reason,
            "segment": self.segment, "endpoint": self.endpoint, "revision": self.revision,
            "access": self.access, "attribution": self.attribution,
        }


class CompiledPolicy:
    def __init__(self, body: dict):
        self.body = body
        self.networks = [
            (item["code"], ipaddress.ip_network(item["cidr"]), item.get("access"))
            for item in body["segments"]
        ]
        self.by_segment: dict[str, list[dict]] = {}
        for grant in body["rules"]:
            self.by_segment.setdefault(grant["segment"], []).append(grant)

    def locate(self, source, access: str | None) -> Decision:
        address = ipaddress.ip_address(source)
        candidates = [row for row in self.networks if address in row[1]]
        if not candidates:
            return Decision(False, "unknown_source")
        if access is not None:
            registered = {row[2] for row in self.networks if row[2] is not None}
            if access not in registered:
                return Decision(False, "unknown_access", access=access, attribution="supplied")
            scoped = [row for row in candidates if row[2] == access]
            if not scoped:
                return Decision(False, "access_mismatch", access=access, attribution="supplied")
            return Decision(True, "located", segment=scoped[0][0], access=access, attribution="supplied")
        if len(candidates) > 1:
            # 旧采集端只有源地址：清单里存在多个归属时不得猜测。
            return Decision(False, "attribution_unresolved", attribution="unresolved")
        code, _network, registered_access = candidates[0]
        return Decision(True, "located", segment=code, access=registered_access, attribution="inferred")

    def decide(self, observation: dict, now: int) -> Decision:
        source = ipaddress.ip_address(observation["source"])
        located = self.locate(source, observation.get("access"))
        if located.reason != "located":
            return located
        segment = located.segment
        if not self.body["from"] <= now < self.body["until"]:
            return Decision(False, "policy_outside_window", segment, access=located.access, attribution=located.attribution)
        if observation["transport"] != "tls":
            return Decision(False, "tls_required", segment, access=located.access, attribution=located.attribution)
        candidates = [
            row for row in self.by_segment.get(segment, [])
            if row["target"]["host"] == observation["host"]
            and observation["address"] in row["target"]["addresses"]
            and observation["port"] in row["target"]["ports"]
        ]
        if not candidates:
            return Decision(False, "destination_not_authorized", segment,
                            access=located.access, attribution=located.attribution)
        grant = next((row for row in candidates if row["from"] <= now < row["until"]), None)
        if grant is None:
            return Decision(False, "lesson_outside_window", segment,
                            access=located.access, attribution=located.attribution)
        scope = (segment, grant["endpoint"], grant["revision"])
        if not observation["tls_verified"]:
            return Decision(False, "unverified_tls", *scope,
                            access=located.access, attribution=located.attribution)
        if observation["pin"] not in grant["target"]["pins"]:
            return Decision(False, "pin_mismatch", *scope,
                            access=located.access, attribution=located.attribution)
        return Decision(True, "approved", *scope, access=located.access, attribution=located.attribution)
