from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from campusguard import codec, wire
from campusguard.control import catalog, evidence, releases, review
from campusguard.gateway import delivery, inspection
from campusguard.storage import Storage

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/training.json"
NORTH = "north-edge"
SOUTH = "south-edge"
SEGMENT = "north-lab"
DEST = "render-service"
START = 1_790_000_000
KEYS = {NORTH: bytes(range(32)), SOUTH: bytes(range(31, -1, -1))}
PIN = "a" * 64
NEW_PIN = "b" * 64


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def flow(**overrides):
    return {
        "source": "192.0.2.12", "address": "198.51.100.16", "port": 443,
        "host": "compute.training.example", "transport": "tls", "tls_verified": True, "pin": PIN,
        **overrides,
    }


def proposal(name="first-week", *, start=START, end=START + 4800, codes=None, grants=None):
    return {
        "release": name, "note": "实训原则复核", "from": start, "until": end,
        "targets": codes if codes is not None else [NORTH],
        "grants": grants if grants is not None else [
            {"segment": SEGMENT, "endpoint": DEST, "from": start + 10, "until": end - 10},
        ],
    }


class Lab(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.control = Storage(self.root / "control.sqlite", "control")
        self.control.initialize()
        self.nodes = {}
        with self.control.transact(START) as tx:
            self.catalog = catalog.provision(tx, fixture(), KEYS)
        for code, key in KEYS.items():
            node = Storage(self.root / (code + ".sqlite"), "gateway")
            node.initialize()
            with node.transact(START) as tx:
                delivery.enroll(tx, code, key)
            self.nodes[code] = node

    def failure(self, code, fn, /, *args, **kwargs):
        with self.assertRaises(codec.Rejected) as result:
            fn(*args, **kwargs)
        self.assertEqual(result.exception.code, code)
        return result.exception

    def freeze(self, item, now=START, *, approve=True):
        with self.control.transact(now) as tx:
            result = releases.draft(tx, item)
            if approve:
                for code in result["gateways"]:
                    self.approve(tx, item["release"], code)
        return result

    def approve(self, tx, name, code):
        review_batch = review.summary(tx, name, code)
        return review.approve(tx, {
            "release": name, "gateway": code, "approval_digest": review_batch["approval_digest"],
            "reviewer": "项目网安值班", "rationale": "确认训练服务和窗口",
        })

    def plan(self, name="first-week", now=START, *, targets=None):
        with self.control.transact(now) as tx:
            return releases.schedule(tx, name, targets)["deliveries"]

    def packet(self, now=START, code=NORTH, generation=1):
        with self.control.transact(now, writable=False) as tx:
            return releases.packet(tx, code, generation, KEYS[code])

    def node_apply(self, message, now=START, code=NORTH, refuse=False):
        with self.nodes[code].transact(now) as tx:
            return delivery.apply(tx, message, KEYS[code], refuse=refuse)

    def send(self, packets, now=START, code=NORTH):
        with self.control.transact(now) as tx:
            return evidence.receive_batch(tx, code, packets, KEYS[code])

    def queued(self, now=START, code=NORTH):
        with self.nodes[code].transact(now, writable=False) as tx:
            return delivery.outbox(tx, KEYS[code], 100)["packets"]

    def flush(self, now=START, code=NORTH, *, confirm=True):
        result = self.send(self.queued(now, code), now, code)
        if confirm:
            self.confirm(result, now, code)
        return result

    def confirm(self, result, now=START, code=NORTH):
        with self.nodes[code].transact(now) as tx:
            return delivery.synchronize(tx, result["confirmation"], KEYS[code])

    def deploy(self, item=None, now=START, code=NORTH):
        item = item or proposal()
        self.freeze(item, now)
        generation = self.plan(item["release"], now, targets=[code])[0]["generation"]
        self.node_apply(self.packet(now, code, generation), now, code)
        self.flush(now, code)
        return generation

    def sample(self, now, items, code=NORTH):
        with self.nodes[code].transact(now) as tx:
            return inspection.capture(tx, KEYS[code], items)

    def external(self, now, actual, example, code=NORTH):
        with self.nodes[code].transact(now) as tx:
            return inspection.ingest_decisions(tx, KEYS[code], [{"actual": actual, "flow": example}])

    def heartbeat(self, now, code=NORTH):
        with self.nodes[code].transact(now) as tx:
            return inspection.heartbeat(tx, KEYS[code])

    def sign_change(self, signed, code=NORTH, **changes):
        return wire.send({**signed["payload"], **changes}, "gateway", KEYS[code])
