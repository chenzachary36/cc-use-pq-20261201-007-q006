from __future__ import annotations

from .. import codec as c, policy
from ..storage import Tx, unpack
from . import inventory, releases


def identifier_map(bundle: dict) -> dict:
    grouped = {}
    for grant in bundle["rules"]:
        key = (grant["segment"], grant["endpoint"])
        grouped.setdefault(key, []).append(grant)
    return grouped


def compare(old: dict, target: dict) -> list[dict]:
    existing = identifier_map(old)
    candidate = identifier_map(target)
    changes = []
    for key in sorted(set(existing) | set(candidate)):
        if existing.get(key) == candidate.get(key):
            continue
        if key not in candidate:
            state = "removed"
        elif key not in existing:
            state = "added"
        else:
            state = "changed"
        changes.append({
            "segment": key[0], "endpoint": key[1], "state": state,
            "current": periods(existing.get(key, [])),
            "proposed": periods(candidate.get(key, [])),
        })
    return changes


def periods(grants: list[dict]) -> list[dict]:
    return [{key: grant[key] for key in ("from", "until", "revision")} for grant in grants]


def readiness(tx: Tx, node, spec: dict, proposed: dict, name: str) -> list[str]:
    reasons = []
    if not node["active"]:
        reasons.append("gateway_retired")
    if tx.now >= spec["until"]:
        reasons.append("release_expired")
    pending = tx.one("SELECT release FROM deployment WHERE gateway=? AND state='pending'", (node["code"],))
    if pending and pending["release"] != name:
        reasons.append("gateway_pending")
    try:
        releases.check_live_inventory(tx, node["code"], proposed)
    except c.Rejected as error:
        reasons.append(error.code)
    return reasons


def segment_map(bundle: dict) -> dict:
    return {row["code"]: {"cidr": row["cidr"], "access": row.get("access")} for row in bundle["segments"]}


def segment_changes(old: dict, target: dict) -> list[dict]:
    existing = segment_map(old)
    candidate = segment_map(target)
    changes = []
    for code in sorted(set(existing) | set(candidate)):
        if existing.get(code) == candidate.get(code):
            continue
        if code not in candidate:
            state = "removed"
        elif code not in existing:
            state = "added"
        else:
            state = "changed"
        changes.append({
            "segment": code, "state": state,
            "current": existing.get(code), "proposed": candidate.get(code),
        })
    return changes


def release_diff(tx: Tx, name: str) -> dict:
    saved = releases.release_view(releases.release_record(tx, name))
    items = []
    for code, proposed in saved["gateways"].items():
        node = inventory.gateway_record(tx, code)
        previous = releases.deployment(tx, code, node["active_plan"]) if node["active_plan"] else None
        active = unpack(previous["body"]) if previous else {"rules": [], "segments": []}
        scope = releases.latest(tx, code)
        old_segments = {segment["code"] for segment in active["segments"]}
        new_segments = {segment["code"] for segment in proposed["segments"]}
        items.append({
            "gateway": code, "current_generation": node["active_plan"] or 0,
            "needs_reconcile": scope["needs_reconcile"], "changes": compare(active, proposed),
            "segment_changes": segment_changes(active, proposed),
            "added_segments": sorted(new_segments - old_segments),
            "removed_segments": sorted(old_segments - new_segments),
            "blocking_reasons": readiness(tx, node, saved, proposed, name),
        })
    return {"release": name, "digest": saved["digest"], "from": saved["from"], "until": saved["until"], "gateways": items}


def probes(tx: Tx, name: str, code: str, raw) -> dict:
    def case(value):
        return c.object_of(value, {"at": c.stamp, "flow": policy.flow})

    tests = c.many(case, 1, 50)(raw)
    item = releases.release_view(releases.release_record(tx, name))
    if code not in item["gateways"]:
        raise c.Rejected("outside_release", "网关不在发布计划范围")
    node = inventory.gateway_record(tx, code)
    current = releases.deployment(tx, code, node["active_plan"]) if node["active_plan"] else None
    incumbent = policy.CompiledPolicy(unpack(current["body"])) if current else None
    prospective = policy.CompiledPolicy({
        "from": item["from"], "until": item["until"], **item["gateways"][code],
    })
    results = []
    for entry in tests:
        baseline = incumbent.decide(entry["flow"], entry["at"]) if incumbent else policy.Decision(False, "no_confirmed_policy")
        future = prospective.decide(entry["flow"], entry["at"])
        results.append({
            "at": entry["at"], "current": baseline.payload(), "proposed": future.payload(),
            "decision_changed": baseline.allow != future.allow,
        })
    return {"release": name, "gateway": code, "results": results}
