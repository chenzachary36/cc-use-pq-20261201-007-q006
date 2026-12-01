from __future__ import annotations

from .. import codec as c, policy

ACK_REASONS = ("installed", "operator_refusal", "expired")
HEARTBEAT_STATES = ("healthy", "local_hold")


def ack(value):
    result = c.object_of(value, {
        "kind": c.choice("ack"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "result": c.choice("applied", "rejected"),
        "reason": c.choice(*ACK_REASONS),
    })
    if (result["result"] == "applied") != (result["reason"] == "installed"):
        raise c.bad("确认结果与原因不一致")
    return result


def observed(value):
    result = c.object_of(value, {
        "kind": c.choice("flow"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "actual": c.choice("allow", "deny"),
        "flow": policy.flow,
    })
    verify_generation(result)
    return result


def heartbeat(value):
    result = c.object_of(value, {
        "kind": c.choice("heartbeat"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "state": c.choice(*HEARTBEAT_STATES),
    })
    verify_generation(result)
    return result


def verify_generation(result):
    if (result["generation"] == 0) != (result["digest"] is None):
        raise c.bad("策略代际与摘要缺省状态不一致")


def parse(payload):
    kind = payload.get("kind")
    if type(kind) is not str:
        raise c.bad("需要网关报文类型")
    variants = {"ack": ack, "flow": observed, "heartbeat": heartbeat}
    if kind not in variants:
        raise c.bad("无法识别的网关报文类型")
    validated = variants[kind](payload)
    if c.canonical(validated) != c.canonical(payload):
        raise c.bad("网关正文须使用规范格式")
    return validated
