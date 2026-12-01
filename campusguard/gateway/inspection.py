from __future__ import annotations

from .. import codec as c, policy
from ..storage import Tx, unpack
from . import delivery


def snapshot(tx: Tx, node) -> tuple[int, str | None, dict | None]:
    plan = delivery.current(tx, node)
    if plan is None:
        return 0, None, None
    return plan["generation"], plan["digest"], unpack(plan["body"])


def enforcement(tx: Tx, node, body: dict | None, observed: dict) -> policy.Decision:
    if node["hold"]:
        return policy.Decision(False, "local_hold")
    if body is None:
        return policy.Decision(False, "no_installed_policy")
    return policy.CompiledPolicy(body).decide(observed, tx.now)


def recordable(decision: policy.Decision) -> bool:
    # 缺少可信接入归属、无法唯一认领的通讯不能用于网关的实际放行。
    return not decision.pending


def scrubbed(flow: dict, decision: policy.Decision) -> dict:
    """无法唯一认领时，不把来源不明的接入归属当成网关实际见到的条件。"""
    if decision.attribution == "supplied":
        # 明确给出但未被当前清单接受的归属是这次通讯的观察条件，需要保留。
        return dict(flow)
    return {key: value for key, value in flow.items() if key != "access"}


def capture(tx: Tx, key: bytes, observations) -> dict:
    node = delivery.verify_appliance(tx, key)
    batch = c.many(policy.flow, 1, 80)(observations)
    scope = snapshot(tx, node)
    reports = []
    for item in batch:
        decision = enforcement(tx, node, scope[2], item)
        stored = item if recordable(decision) else scrubbed(item, decision)
        packet = delivery.append(tx, node, key, "flow", {
            "generation": scope[0], "digest": scope[1], "flow": stored,
            "actual": "allow" if decision.allow else "deny",
        })
        reports.append({"sequence": packet["payload"]["sequence"], **decision.payload()})
        node = delivery.appliance(tx)
    return {"gateway": node["code"], "decisions": reports}


def ingest_decisions(tx: Tx, key: bytes, observations) -> dict:
    def observed(value):
        return c.object_of(value, {"flow": policy.flow, "actual": c.choice("allow", "deny")})

    node = delivery.verify_appliance(tx, key)
    batch = c.many(observed, 1, 80)(observations)
    generation, digest, body = snapshot(tx, node)
    sequences = []
    for record in batch:
        stored = record
        if body is not None:
            decision = policy.CompiledPolicy(body).locate(
                record["flow"]["source"], record["flow"].get("access"),
            )
            if not recordable(decision):
                stored = {**record, "flow": scrubbed(record["flow"], decision)}
        packet = delivery.append(tx, node, key, "flow", {
            "generation": generation, "digest": digest, **stored,
        })
        sequences.append(packet["payload"]["sequence"])
        node = delivery.appliance(tx)
    return {"gateway": node["code"], "sequences": sequences}


def evaluate(tx: Tx, key: bytes, raw) -> dict:
    node = delivery.verify_appliance(tx, key)
    flow = policy.flow(raw)
    generation, digest, body = snapshot(tx, node)
    choice = enforcement(tx, node, body, flow)
    return {"gateway": node["code"], "generation": generation, "digest": digest, **choice.payload()}


def heartbeat(tx: Tx, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    generation, digest, _ = snapshot(tx, node)
    packet = delivery.append(tx, node, key, "heartbeat", {
        "generation": generation, "digest": digest,
        "state": "local_hold" if node["hold"] else "healthy",
    })
    return {"sequence": packet["payload"]["sequence"]}


def enter_hold(tx: Tx, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    if node["hold"]:
        return {**delivery.view(node), "replayed": True}
    tx.run("UPDATE appliance SET hold=1 WHERE id=1")
    marker = heartbeat(tx, key)
    return {**delivery.view(delivery.appliance(tx)), "replayed": False, "outbox_sequence": marker["sequence"]}
