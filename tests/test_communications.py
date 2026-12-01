from campusguard import checkup, codec, exchange, wire
from campusguard.control import coverage, inventory, reports, snapshot, triage, watch
from campusguard.gateway import delivery, inspection
from campusguard.storage import Storage

from support import DEST, KEYS, NEW_PIN, NORTH, SEGMENT, SOUTH, START, Lab, flow, proposal


class Communications(Lab):
    def test_flow_window_bounds_and_ipv6_net_segmentation(self):
        grant = {"segment": "north-v6", "endpoint": DEST, "from": START + 10, "until": START + 30}
        self.deploy(proposal(grants=[grant], end=START + 50))
        test = flow(source="2001:DB8:10::1", address="2001:db8:20::7", host="COMPUTE.TRAINING.EXAMPLE.")
        samples = []
        for tick in (START + 9, START + 10, START + 29, START + 30, START + 50):
            samples.append(self.sample(tick, [test])["decisions"][0])
        self.assertEqual([row["reason"] for row in samples], [
            "lesson_outside_window", "approved", "approved", "lesson_outside_window", "policy_outside_window",
        ])
        self.assertEqual([row["allow"] for row in samples], [False, True, True, False, False])
        captured = self.flush(START + 51)
        self.assertTrue(all(row["state"] == "consistent" for row in captured["receipts"]))

    def test_missing_real_receipt_does_not_enable_and_real_upload_can_be_retried(self):
        self.freeze(proposal())
        self.plan()
        self.node_apply(self.packet())
        before = self.queued()[0]
        self.sample(START + 20, [flow()])
        packets = self.queued()
        self.failure("sequence_gap", self.send, packets[1:], START + 20)
        first = self.send(packets, START + 20)
        self.assertEqual(first["receipts"][1]["expected"]["reason"], "approved")
        again = self.send(packets, START + 21)
        self.assertTrue(all(item["replayed"] for item in again["receipts"]))
        self.assertEqual(again["confirmation"], first["confirmation"])
        synchronized = self.confirm(again, START + 21)
        self.assertEqual(synchronized["remaining"], 0)
        self.assertEqual(self.queued(START + 21), [])
        wrong = self.sign_change(before, reason="expired", result="rejected")
        self.failure("sequence_conflict", self.send, [wrong], START + 22)

    def test_mixed_batch_is_atomic_on_invalid_second_envelope(self):
        self.freeze(proposal())
        self.plan()
        self.node_apply(self.packet())
        self.sample(START + 15, [flow()])
        messages = self.queued()
        forged = {**messages[1], "tag": "0" * 64}
        self.failure("bad_signature", self.send, [messages[0], forged], START + 15)
        with self.control.transact(START + 15, writable=False) as tx:
            state = inventory.gateway_record(tx, NORTH)
            self.assertEqual(state["stream_head"], 0)
            self.assertIsNone(state["active_plan"])
        self.assertEqual(self.send(messages, START + 15)["receipts"][-1]["state"], "consistent")

    def test_late_evidence_keeps_prior_extent_and_masks_sources(self):
        self.deploy()
        self.freeze(proposal("next-week", grants=[]), START + 100)
        self.plan("next-week", START + 100)
        self.node_apply(self.packet(START + 100, generation=2), START + 100)
        self.flush(START + 100)
        self.external(START + 101, "allow", flow())
        raw = self.queued()[0]
        late = self.sign_change(raw, at=START + 30, generation=1, digest=self.packet_for_closed())
        answer = self.send([late], START + 125)["receipts"][0]
        self.assertEqual(answer["state"], "consistent")
        self.assertEqual(answer["expected"]["revision"], 1)
        current = self.sign_change(raw, sequence=4)
        result = self.send([current], START + 126)["receipts"][0]
        self.assertEqual(result["expected"]["reason"], "destination_not_authorized")
        with self.control.transact(START + 127, writable=False) as tx:
            snapshot = reports.visit(tx, after=0, through=None, limit=10, state=None, gateway=NORTH)
            self.assertEqual(len(snapshot["findings"]), 1)
            issue = snapshot["findings"][0]
            self.assertEqual(issue["code"], "unexpected_allow")
            self.assertEqual(issue["detail"]["source_prefix"], "192.0.2.0/24")
            self.assertNotIn("192.0.2.12", str(snapshot))

    def packet_for_closed(self):
        with self.control.transact(START, writable=False) as tx:
            return tx.one("SELECT digest FROM deployment WHERE gateway=? AND generation=1", (NORTH,))["digest"]

    def test_gateway_hold_has_own_finding_and_cannot_be_cleared_by_old_plan(self):
        self.deploy()
        first = self.packet()
        with self.nodes[NORTH].transact(START + 20) as tx:
            self.assertTrue(inspection.enter_hold(tx, KEYS[NORTH])["hold"])
            denied = inspection.evaluate(tx, KEYS[NORTH], flow())
            self.assertEqual(denied["reason"], "local_hold")
        self.assertTrue(self.node_apply(first, START + 21)["replayed"])
        current = self.flush(START + 21)["receipts"][0]
        self.assertEqual(current["state"], "local_hold")
        with self.control.transact(START + 22, writable=False) as tx:
            self.assertEqual(watch.health_row(tx, inventory.gateway_record(tx, NORTH))["state"], "needs_reconcile")
        self.deploy(proposal("repair-release"), START + 23)
        with self.nodes[NORTH].transact(START + 24) as tx:
            self.assertTrue(inspection.evaluate(tx, KEYS[NORTH], flow())["allow"])
        with self.control.transact(START + 24, writable=False) as tx:
            state = watch.health_row(tx, inventory.gateway_record(tx, NORTH))
            self.assertFalse(inventory.gateway_record(tx, NORTH)["reconcile"])
            self.assertEqual(state["state"], "needs_new_heartbeat")
        self.heartbeat(START + 25)
        self.flush(START + 25)
        with self.control.transact(START + 26, writable=False) as tx:
            self.assertEqual(watch.health_row(tx, inventory.gateway_record(tx, NORTH))["state"], "confirmed")

    def test_confirmation_is_bound_to_contiguous_local_fingerprints(self):
        self.deploy()
        self.sample(START + 20, [flow(), flow(tls_verified=False)])
        messages = self.queued()
        receipt = self.send(messages, START + 20)
        body = receipt["confirmation"]["payload"]
        swapped = wire.send({**body, "receipts": list(reversed(body["receipts"]))}, "controller", KEYS[NORTH])
        self.failure("confirmation_gap", self.confirm, {"confirmation": swapped}, START + 20)
        wrong = {"sequence": body["receipts"][0]["sequence"], "fingerprint": "1" * 64}
        mismatch = wire.send({**body, "receipts": [wrong]}, "controller", KEYS[NORTH])
        self.failure("confirmation_mismatch", self.confirm, {"confirmation": mismatch}, START + 20)
        self.assertEqual(len(self.queued()), 2)
        self.assertEqual(self.confirm(receipt, START + 20)["acknowledged"], 3)

    def test_window_report_distinguishes_time_without_policy_from_unreceived_evidence(self):
        self.deploy(proposal(start=START + 10, end=START + 100))
        self.sample(START + 20, [flow()])
        self.flush(START + 25)
        self.deploy(proposal("next-week", start=START + 110, end=START + 200), START + 120)
        with self.control.transact(START + 160, writable=False) as tx:
            bounds = coverage.confirmed_coverage(tx, NORTH, START, START + 150, endpoint=DEST, segment=SEGMENT)
            self.assertEqual(bounds["policy_gaps"], [
                {"from": START, "until": START + 10},
                {"from": START + 100, "until": START + 120},
            ])
            self.assertEqual(bounds["confirmed_grants"][0]["from"], START + 20)
            progress = coverage.arrival_progress(tx, NORTH, 0, None, 2)
            self.assertEqual(progress["through"], 3)
            self.assertEqual(progress["results"][-1]["delay_seconds"], 5)
            self.assertEqual(progress["next"], 2)
            self.failure("outside_gateway", coverage.confirmed_coverage, tx, SOUTH, START, START + 150,
                         endpoint=None, segment=SEGMENT)

    def test_timeline_and_triage_show_priority_without_overwriting_reconcile(self):
        self.deploy()
        self.external(START + 25, "deny", flow())
        self.external(START + 26, "allow", flow(tls_verified=False))
        entries = self.queued()
        altered = self.sign_change(entries[-1], digest="c" * 64)
        self.send([entries[0], altered], START + 30)
        with self.control.transact(START + 30) as tx:
            first = triage.queue(tx, site="north-school", limit=1, after_rank=0, after_id=0)
            urgent = first["open"][0]
            self.assertEqual(urgent["priority"], "critical")
            summary = triage.review_batch(tx, {"gateway": NORTH, "items": [
                {"id": urgent["id"], "reference": "事件甲", "decision": "confirmed"},
            ]})
            self.assertTrue(summary["recorded"][0]["recorded"])
            closed = reports.close(tx, urgent["id"], "已核对策略交付", gateway=NORTH)
            self.assertFalse(closed["replayed"])
            self.assertTrue(reports.close(tx, urgent["id"], "已核对策略交付", gateway=NORTH)["replayed"])
        with self.control.transact(START + 31, writable=False) as tx:
            self.assertTrue(inventory.gateway_record(tx, NORTH)["reconcile"])
            same = watch.explain(tx, NORTH, 3)
            self.assertEqual({item["code"] for item in same["findings"]}, {"unexpected_allow", "policy_drift"})
            self.assertEqual([item["code"] for item in triage.queue(
                tx, site=None, limit=5, after_rank=0, after_id=0,
            )["open"]], ["policy_drift", "unexpected_deny"])

    def test_readable_archive_distinguishes_when_controller_lacks_received_evidence(self):
        self.freeze(proposal())
        self.plan()
        offline = self.root / "audit-copy.sqlite"
        backup = snapshot.backup(self.control, offline)
        self.assertEqual(backup["counts"]["deployment"], 1)
        self.node_apply(self.packet())
        self.flush()
        archive = Storage(offline, "control")
        with archive.transact(START + 20) as tx:
            request = checkup.request(tx, NORTH, KEYS[NORTH], "archive", 120)
        with self.nodes[NORTH].transact(START + 21) as tx:
            proof = checkup.respond(tx, request, KEYS[NORTH])
        with archive.transact(START + 22) as tx:
            diagnosis = checkup.verify(tx, proof, KEYS[NORTH])
            self.assertEqual(diagnosis["policy_status"], "application_receipt_needed")
            self.assertEqual(diagnosis["stream_status"], "controller_missing_acknowledged_evidence")
            self.assertIsNone(inventory.gateway_record(tx, NORTH)["active_plan"])
            self.assertTrue(checkup.verify(tx, proof, KEYS[NORTH])["replayed"])
        summary = snapshot.inspect(offline)
        self.assertEqual(summary["counts"]["receipt"], 0)
        self.assertEqual(summary["counts"]["checkup"], 1)

    def test_file_exchange_retries_after_controller_commit_and_response_failure(self):
        self.freeze(proposal())
        self.plan()
        folder = self.root / "handoff"
        folder.mkdir()
        key = KEYS[NORTH]
        exported = exchange.outbound_plan(self.control, folder, key, START, NORTH, 1)
        self.assertTrue(exported["created"])
        self.assertFalse(exchange.outbound_plan(self.control, folder, key, START, NORTH, 1)["created"])
        manifest_path = folder / "plan.north-edge.1.json"
        result = exchange.inbound_plan(self.nodes[NORTH], manifest_path, key, START, refuse=False)
        self.assertEqual(result["outbox_sequence"], 1)
        outgoing = exchange.outbound_observations(self.nodes[NORTH], folder, key, START, 50)
        self.assertEqual(outgoing["count"], 1)
        transfer = folder / "upload.north-edge.1.1.json"
        with self.assertRaises(FileNotFoundError):
            exchange.inbound_observations(self.control, transfer, self.root / "unavailable", key, START)
        with self.control.transact(START, writable=False) as tx:
            self.assertEqual(inventory.gateway_record(tx, NORTH)["active_plan"], 1)
        sync = exchange.inbound_observations(self.control, transfer, folder, key, START)
        self.assertEqual(sync["replayed"], 1)
        done = exchange.inbound_confirmation(self.nodes[NORTH], folder / "confirm.north-edge.1.1.json", key, START)
        self.assertEqual(done["remaining"], 0)
        self.assertIsNone(exchange.outbound_observations(self.nodes[NORTH], folder, key, START, 50)["path"])

    def test_clock_regression_prevents_old_policy_from_reopening(self):
        self.deploy(proposal(end=START + 60))
        self.assertFalse(self.sample(START + 60, [flow()])["decisions"][0]["allow"])
        self.failure("clock_regression", self.sample, START + 30, [flow()])
        self.assertEqual(len(self.queued(START + 60)), 1)

    def test_input_normalization_preserves_protocol_boundaries(self):
        self.assertEqual(codec.network("2001:0DB8:abcd::/48"), "2001:db8:abcd::/48")
        self.failure("invalid_input", codec.parse, b'{"gateway":"north-edge","gateway":"other"}')
        self.failure("invalid_input", codec.parse, b'{"time":2.4}')
        self.failure("invalid_input", codec.network, "192.0.2.2/28")
        self.failure("invalid_input", codec.ip, "::ffff:192.0.2.9")
        self.failure("invalid_input", codec.host, "192.0.2.1")
