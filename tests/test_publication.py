from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from campusguard import codec, policy, wire
from campusguard.control import catalog, inventory, preview, releases, review, watch
from campusguard.gateway import delivery

from support import DEST, KEYS, NEW_PIN, NORTH, PIN, SEGMENT, SOUTH, START, Lab, fixture, flow, proposal


class Publication(Lab):
    def test_catalog_reuses_exact_registration_and_rolls_back_batch(self):
        with self.control.transact(START) as tx:
            result = catalog.provision(tx, fixture(), KEYS)
            self.assertEqual(3, len(result["segments"]))
            self.assertEqual([1, 1], [row["revision"] for row in result["endpoints"]])
            self.assertEqual(tx.one("SELECT count(*) as n FROM history")["n"], 7)
        duplicate = fixture()
        duplicate["segments"].append({
            "code": "overlap-lab", "gateway": NORTH, "cidr": "192.0.2.0/28", "label": "相交网段",
        })
        def update():
            with self.control.transact(START + 2) as tx:
                return catalog.provision(tx, duplicate, KEYS)
        self.failure("overlapping_segments", update)
        with self.control.transact(START, writable=False) as tx:
            self.assertEqual(len(inventory.gateway_segments(tx, NORTH)), 2)
            self.assertEqual(len(inventory.overview(tx, "south-school", "", 10)["gateways"]), 1)
            self.assertEqual(tx.one("SELECT count(*) as n FROM history")["n"], 7)

    def test_gateway_keys_must_not_be_shared(self):
        candidate = {"code": "west-edge", "site": "west-school", "label": "西校区"}
        def register():
            with self.control.transact(START) as tx:
                return inventory.register_gateway(tx, candidate, KEYS[NORTH])
        self.failure("key_in_use", register)
        with self.control.transact(START, writable=False) as tx:
            self.assertIsNone(tx.one("SELECT * FROM gateway WHERE code='west-edge'"))
            self.failure("wrong_key", inventory.verified_gateway, tx, NORTH, KEYS[SOUTH])

    def test_preview_does_not_treat_a_pending_delivery_as_active(self):
        item = proposal()
        self.freeze(item, approve=False)
        self.failure("approval_required", self.plan)
        with self.control.transact(START, writable=False) as tx:
            review_card = preview.release_diff(tx, item["release"])
            self.assertEqual(review_card["gateways"][0]["changes"][0]["state"], "added")
            script = [{"at": START + 20, "flow": flow()}]
            previewed = preview.probes(tx, item["release"], NORTH, script)["results"][0]
            self.assertEqual(previewed["current"]["reason"], "no_confirmed_policy")
            self.assertTrue(previewed["proposed"]["allow"])
        with self.control.transact(START) as tx:
            self.approve(tx, item["release"], NORTH)
        planned = self.plan()[0]
        self.assertEqual(planned["state"], "pending")
        self.assertEqual(planned["parent"], 0)
        self.assertTrue(self.plan()[0]["reused"])
        self.node_apply(self.packet())
        with self.control.transact(START, writable=False) as tx:
            self.assertEqual(releases.latest(tx, NORTH)["deployments"][0]["state"], "pending")
            self.assertIsNone(watch.chain(tx, NORTH, 1)["receipt"])
        filtered = self.flush()["receipts"][0]
        self.assertEqual(filtered["state"], "applied")
        with self.control.transact(START, writable=False) as tx:
            chain = watch.chain(tx, NORTH, 1)
            self.assertEqual(chain["approval"]["reviewer"], "项目网安值班")
            self.assertEqual(chain["receipt"]["sequence"], 1)
            self.assertEqual(chain["delivery"]["state"], "applied")

    def test_schedule_validates_all_targets_and_stale_directory(self):
        release = proposal(codes=[NORTH, SOUTH])
        self.freeze(release)
        endpoint = fixture()["endpoints"][0]
        endpoint["expected"] = 1
        endpoint["target"] = {**endpoint["target"], "pins": [NEW_PIN]}
        with self.control.transact(START + 1) as tx:
            self.assertEqual(inventory.register_endpoint(tx, endpoint)["revision"], 2)
        self.failure("inventory_changed", self.plan, now=START + 1)
        with self.control.transact(START + 1, writable=False) as tx:
            comparison = preview.release_diff(tx, release["release"])["gateways"]
            self.assertIn("inventory_changed", comparison[0]["blocking_reasons"])
            self.assertEqual(tx.one("SELECT count(*) AS n FROM deployment")["n"], 0)
            frozen = releases.release_view(releases.release_record(tx, release["release"]))
            self.assertEqual(frozen["gateways"][NORTH]["rules"][0]["target"]["pins"], [PIN])

    def test_approval_is_bound_to_parent_and_reapproved_after_new_manifest(self):
        standby = proposal("standby-version", grants=[])
        self.freeze(standby)
        self.deploy()
        self.failure("approval_required", self.plan, "standby-version")
        with self.control.transact(START) as tx:
            prior = review.summary(tx, "standby-version", NORTH)
            self.assertFalse(prior["matches"])
            latest = self.approve(tx, "standby-version", NORTH)
            self.assertEqual(latest["approval"]["baseline"], 1)
            self.assertEqual(len(review.past(tx, "standby-version", NORTH, 0, 10)["reviews"]), 2)
        plan = self.plan("standby-version")[0]
        self.assertEqual(plan["parent"], 1)
        self.assertEqual(plan["review_id"], 2)

    def test_withdrawal_cannot_cancel_a_manifest_already_sent(self):
        self.freeze(proposal())
        with self.control.transact(START) as tx:
            cancelled = review.withdraw(tx, "first-week", NORTH, "改动尚未下发")
            self.assertTrue(cancelled["withdrawn"])
        self.failure("approval_required", self.plan)
        with self.control.transact(START) as tx:
            self.approve(tx, "first-week", NORTH)
        self.plan()
        def withdraw():
            with self.control.transact(START) as tx:
                return review.withdraw(tx, "first-week", NORTH, "策略已出库")
        self.failure("delivery_underway", withdraw)

    def test_switch_preserves_historical_policy_and_rejection_does_not_advance(self):
        self.deploy()
        self.freeze(proposal("second-week", grants=[]), START + 1)
        rejected_plan = self.plan("second-week", START + 1)[0]
        self.assertEqual(rejected_plan["parent"], 1)
        signed = self.packet(START + 1, generation=2)
        refusal = self.node_apply(signed, START + 1, refuse=True)
        self.assertEqual(refusal["result"], "rejected")
        self.assertTrue(self.node_apply(signed, START + 1)["replayed"])
        self.flush(START + 1)
        with self.control.transact(START + 1, writable=False) as tx:
            self.assertEqual(inventory.gateway_record(tx, NORTH)["active_plan"], 1)
            rejected = watch.chain(tx, NORTH, 2)
            self.assertEqual(rejected["delivery"]["state"], "rejected")
        next_generation = self.deploy(proposal("third-week", grants=[]), START + 2)
        self.assertEqual(next_generation, 3)
        with self.control.transact(START + 2, writable=False) as tx:
            all_rows = watch.timeline(tx, NORTH, after=0, limit=10)["deliveries"]
            self.assertEqual([row["state"] for row in all_rows], ["closed", "rejected", "applied"])
            self.assertEqual([row["confirmed_receipt"] for row in all_rows], [1, 2, 3])

    def test_pending_expired_manifest_is_rejected_with_real_node_receipt(self):
        draft = proposal(end=START + 40)
        self.freeze(draft)
        self.plan()
        payload = self.packet()
        result = self.node_apply(payload, START + 40)
        self.assertEqual(result["result"], "rejected")
        with self.control.transact(START + 40, writable=False) as tx:
            state = watch.health_row(tx, inventory.gateway_record(tx, NORTH))
            self.assertEqual(state["pending_status"], "waiting_for_expired_manifest_receipt")
        result = self.flush(START + 40)["receipts"][0]
        self.assertEqual(result["state"], "rejected")
        self.assertEqual(self.deploy(proposal("replacement"), START + 41), 2)

    def test_manifest_signature_scope_and_duplicate_handling(self):
        self.freeze(proposal(codes=[NORTH, SOUTH]))
        self.plan()
        encoded = self.packet()
        tampered = {**encoded, "tag": "0" * 64}
        self.failure("bad_signature", self.node_apply, tampered)
        self.failure("bad_signature", self.node_apply, encoded, code=SOUTH)
        signed_other = wire.send(encoded["payload"], "controller", KEYS[SOUTH])
        self.failure("wrong_gateway", self.node_apply, signed_other, code=SOUTH)
        original = self.node_apply(encoded)
        duplicate = self.node_apply(encoded)
        self.assertEqual(original["outbox_sequence"], 1)
        self.assertTrue(duplicate["replayed"])
        self.assertEqual(len(self.queued()), 1)
        self.assertEqual(self.flush()["receipts"][0]["state"], "applied")

    def test_concurrent_schedule_returns_one_generation_and_one_history_event(self):
        self.freeze(proposal())
        sync = Barrier(2)
        def attempt():
            sync.wait(timeout=4)
            return self.plan()[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result(timeout=5) for f in [pool.submit(attempt), pool.submit(attempt)]]
        self.assertEqual([1, 1], [item["generation"] for item in results])
        self.assertEqual(sum(item["reused"] for item in results), 1)
        with self.control.transact(START, writable=False) as tx:
            entries = tx.one("SELECT count(*) FROM history WHERE action='delivery_scheduled'")
            self.assertEqual(entries[0], 1)

    def test_overlap_conflicts_and_minimum_tls_attributes(self):
        first = proposal()
        conflicting = dict(first["grants"][0], until=START + 20)
        first["grants"].append(conflicting)
        self.failure("overlapping_grants", self.freeze, first)
        self.deploy()
        requested = [
            flow(transport="tcp"), flow(tls_verified=False), flow(pin=NEW_PIN),
            flow(address="198.51.100.99"), flow(source="192.0.2.200"),
        ]
        decisions = self.sample(START + 10, requested)["decisions"]
        self.assertEqual([result["reason"] for result in decisions], [
            "tls_required", "unverified_tls", "pin_mismatch", "destination_not_authorized", "unknown_source",
        ])
        self.assertFalse(any(item["allow"] for item in decisions))
        self.assertEqual(len(self.flush(START + 10)["receipts"]), 5)

    def test_retirement_checks_live_policy_references_and_excludes_new_drafts(self):
        self.deploy()
        def retire(when):
            with self.control.transact(when) as tx:
                return inventory.retire(tx, "endpoint", DEST)
        self.failure("still_in_use", retire, START + 180)
        self.assertEqual(retire(START + 4800)["state"], "retired")
        self.failure("endpoint_retired", self.freeze, proposal("after-window", start=START + 4801,
                      end=START + 5000), START + 4801)
        with self.control.transact(START + 4801, writable=False) as tx:
            revisions = catalog.revision_history(tx, DEST, 0, 5)
            self.assertEqual(revisions["selected"], 1)
            self.assertFalse(revisions["active"])
