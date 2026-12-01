from __future__ import annotations

from .. import codec as c
from ..storage import Tx, unpack
from . import inventory, ledger


def provision(tx: Tx, raw, keys: dict[str, bytes]) -> dict:
    sections = c.object_of(raw, {
        "gateways": c.many(lambda value: c.object_of(value, {
            "code": c.identifier, "site": c.identifier, "label": c.text(80),
        }), 0, 30),
        "segments": c.many(lambda value: c.object_of(value, {
            "code": c.identifier, "gateway": c.identifier, "cidr": c.network, "label": c.text(80),
            "access": c.Optional(c.nullable(c.identifier), None),
        }), 0, 100),
        "endpoints": c.many(lambda value: value, 0, 80),
    })
    if not any(sections.values()):
        raise c.bad("至少有一类待登记对象")
    codes = {item["code"] for item in sections["gateways"]}
    if len(codes) != len(sections["gateways"]) or set(keys) != codes:
        raise c.bad("所有登记网关需要恰好一份各自的密钥")
    gateways = [inventory.register_gateway(tx, row, keys[row["code"]]) for row in sections["gateways"]]
    segments = [inventory.register_segment(tx, row) for row in sections["segments"]]
    endpoints = [inventory.register_endpoint(tx, row) for row in sections["endpoints"]]
    return {"gateways": gateways, "segments": segments, "endpoints": endpoints}


def list_endpoints(tx: Tx, after: str, limit: int, include_retired: bool) -> dict:
    filter_sql = " AND active=1" if not include_retired else ""
    records = tx.rows(
        "SELECT * FROM endpoint WHERE code>?" + filter_sql + " ORDER BY code LIMIT ?", (after, limit + 1),
    )
    endpoints = [inventory.endpoint_view(tx, row) for row in records[:limit]]
    return {"endpoints": endpoints, "next": endpoints[-1]["code"] if len(records) > limit else None}


def revision_history(tx: Tx, code: str, after: int, limit: int) -> dict:
    target = inventory.endpoint_record(tx, code)
    rows = tx.rows(
        "SELECT revision,fields FROM destination WHERE endpoint=? AND revision>? ORDER BY revision LIMIT ?",
        (code, after, limit + 1),
    )
    first = [{"revision": row["revision"], "target": unpack(row["fields"])} for row in rows[:limit]]
    return {
        "endpoint": code, "active": bool(target["active"]), "selected": target["selected"], "revisions": first,
        "next": first[-1]["revision"] if len(rows) > limit else None,
    }


def edit_gateway_label(tx: Tx, code: str, label: str) -> dict:
    node = inventory.gateway_record(tx, code)
    if node["label"] != label:
        tx.run("UPDATE gateway SET label=? WHERE code=?", (label, code))
        ledger.write(tx, "gateway_label_changed", code, {"prior": node["label"], "label": label})
    return inventory.gateway_view(inventory.gateway_record(tx, code))
