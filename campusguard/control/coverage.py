from __future__ import annotations

from .. import codec as c, policy
from ..storage import Tx, unpack
from . import inventory, releases


def clipped(start: int, end: int, lower: int, upper: int) -> tuple[int, int] | None:
    left, right = max(start, lower), min(end, upper)
    return (left, right) if left < right else None


def policy_intervals(tx: Tx, gateway: str, start: int, end: int):
    return tx.rows(
        "SELECT * FROM deployment WHERE gateway=? AND applied_at IS NOT NULL AND applied_at<? "
        "AND (settled_at IS NULL OR settled_at>?) ORDER BY applied_at,generation",
        (gateway, end, start),
    )


def confirmed_coverage(tx: Tx, code: str, start: int, end: int, *, endpoint: str | None, segment: str | None,
                       access: str | None = None) -> dict:
    inventory.gateway_record(tx, code)
    c.span(start, end, maximum=policy.RULE_WINDOW)
    if end > tx.now:
        raise c.Rejected("coverage_not_elapsed", "覆盖核对只接受已经过去的区间")
    if endpoint is not None:
        inventory.endpoint_record(tx, endpoint)
    if segment is not None:
        item = inventory.segment_record(tx, segment)
        if item["gateway"] != code:
            raise c.Rejected("outside_gateway", "网段不属于此网关")
        if access is not None and item["access"] != access:
            raise c.Rejected("outside_access", "网段不属于该接入归属")
    configurations = []
    grants = []
    for row in policy_intervals(tx, code, start, end):
        base = clipped(start, end, row["applied_at"], row["settled_at"] if row["settled_at"] is not None else end)
        if base is None:
            continue
        manifest = unpack(row["body"])
        bounded = clipped(base[0], base[1], manifest["from"], manifest["until"])
        if bounded is None:
            continue
        generation = row["generation"]
        configurations.append({"from": bounded[0], "until": bounded[1], "generation": generation, "release": row["release"]})
        scope_access = {item["code"]: item.get("access") for item in manifest["segments"]}
        for item in manifest["rules"]:
            if endpoint is not None and item["endpoint"] != endpoint:
                continue
            if segment is not None and item["segment"] != segment:
                continue
            if access is not None and scope_access.get(item["segment"]) != access:
                continue
            scope = clipped(bounded[0], bounded[1], item["from"], item["until"])
            if scope:
                grants.append({
                    "generation": generation, "from": scope[0], "until": scope[1],
                    "segment": item["segment"], "access": scope_access.get(item["segment"]),
                    "endpoint": item["endpoint"], "revision": item["revision"],
                })
    return {
        "gateway": code, "from": start, "until": end,
        "coverage": configurations, "policy_gaps": gaps(start, end, configurations),
        "confirmed_grants": grants, "meaning": "confirmed_policy_windows",
    }


def gaps(start: int, end: int, windows: list[dict]) -> list[dict]:
    last = start
    missing = []
    for item in windows:
        if item["from"] > last:
            missing.append({"from": last, "until": item["from"]})
        last = max(last, item["until"])
    if last < end:
        missing.append({"from": last, "until": end})
    return missing


def arrival_progress(tx: Tx, code: str, after: int, through: int | None, limit: int) -> dict:
    node = inventory.gateway_record(tx, code)
    boundary = max(node["stream_head"], after) if through is None else through
    if boundary < after:
        raise c.bad("结束序号不能小于开始序号")
    rows = tx.rows(
        "SELECT sequence,kind,claimed_at,received_at,response FROM receipt WHERE gateway=? "
        "AND sequence>? AND sequence<=? ORDER BY sequence LIMIT ?",
        (code, after, boundary, limit + 1),
    )
    items = []
    for receipt in rows[:limit]:
        outcome = unpack(receipt["response"])
        items.append({
            "sequence": receipt["sequence"], "kind": receipt["kind"], "observed_at": receipt["claimed_at"],
            "received_at": receipt["received_at"], "delay_seconds": receipt["received_at"] - receipt["claimed_at"],
            "state": outcome["state"], "fingerprint": outcome["fingerprint"],
        })
    return {"gateway": code, "through": boundary, "results": items,
            "next": items[-1]["sequence"] if len(rows) > limit else None}
