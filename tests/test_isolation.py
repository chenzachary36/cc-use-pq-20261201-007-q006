from campusguard import codec, policy
from campusguard.control import catalog, coverage, inventory, preview, reports, triage, watch
from campusguard.gateway import inspection
from campusguard.storage import unpack

from support import DEST, KEYS, NORTH, PIN, SEGMENT, START, Lab, fixture, flow, proposal


def segment_rows(*entries):
    return [
        {"code": code, "cidr": cidr, "access": access}
        for code, cidr, access in entries
    ]


class Isolation(Lab):
    def isolated_catalog(self, *, north_access="north-realm", south_access="south-realm",
                         south_code="south-lab-north"):
        item = fixture()
        item["segments"] = [
            {"code": SEGMENT, "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "北校区实训网",
             "access": north_access},
            {"code": south_code, "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "南校区实训网",
             "access": south_access},
        ]
        with self.control.transact(START) as tx:
            return catalog.provision(tx, item, KEYS)

    def replace_segments(self):
        with self.control.transact(START) as tx:
            tx.run("DELETE FROM segment")

    def isolated_release(self, *, south_endpoint="course-files", name="isolation-week"):
        render = {"segment": SEGMENT, "endpoint": DEST, "from": START + 10, "until": START + 500}
        files = {"segment": "south-lab-north", "endpoint": south_endpoint,
                 "from": START + 10, "until": START + 500}
        return proposal(name, end=START + 600, grants=[render, files])

    # 目录 ---------------------------------------------------------------

    def test_registered_access_lets_same_cidr_register_twice(self):
        self.replace_segments()
        result = self.isolated_catalog()
        self.assertEqual([row["access"] for row in result["segments"]], ["north-realm", "south-realm"])
        with self.control.transact(START, writable=False) as tx:
            self.assertEqual(len(inventory.gateway_segments(tx, NORTH)), 2)

    def test_overlap_without_distinct_access_is_still_refused(self):
        for access in (None, "shared-realm"):
            item = fixture()
            item["segments"].append({
                "code": "overlap-lab", "gateway": NORTH, "cidr": "192.0.2.0/28",
                "label": "重叠网段", **({"access": access} if access else {}),
            })
            # 现有 north-lab 没有登记归属，任何重叠地址都不得加入。
            def update():
                with self.control.transact(START) as tx:
                    return catalog.provision(tx, item, KEYS)
            self.failure("overlapping_segments", update)

    def test_same_access_cannot_claim_overlapping_addresses(self):
        self.replace_segments()
        item = fixture()
        item["segments"] = [
            {"code": SEGMENT, "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "北", "access": "north-realm"},
            {"code": "second", "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "重复", "access": "north-realm"},
        ]
        def update():
            with self.control.transact(START) as tx:
                return catalog.provision(tx, item, KEYS)
        self.failure("overlapping_segments", update)

    def test_access_can_be_supplemented_on_existing_segment_without_new_code(self):
        with self.control.transact(START) as tx:
            row = inventory.register_segment(tx, {
                "code": SEGMENT, "gateway": NORTH, "cidr": "192.0.2.0/26",
                "label": "北校区样例实训网", "access": "north-realm",
            })
        self.assertEqual(row["access"], "north-realm")
        with self.control.transact(START, writable=False) as tx:
            self.assertEqual(inventory.segment_record(tx, SEGMENT)["access"], "north-realm")

    # 策略 ---------------------------------------------------------------

    def test_compiled_policy_resolves_by_access_only(self):
        body = policy.manifest({
            "gateway": NORTH, "release": "rel", "generation": 1, "parent": 0,
            "created_at": START - 10, "from": START, "until": START + 100,
            "segments": segment_rows((SEGMENT, "192.0.2.0/26", "north-realm"),
                                     ("south-lab-north", "192.0.2.0/26", "south-realm")),
            "rules": [
                {"segment": SEGMENT, "endpoint": "render", "from": START, "until": START + 100,
                 "revision": 1, "target": {"host": "compute.training.example",
                                           "addresses": ["198.51.100.16"], "ports": [443], "pins": [PIN]}},
            ],
        })
        compiled = policy.CompiledPolicy(body)
        north = compiled.decide(flow(access="north-realm"), START + 10)
        south = compiled.decide(flow(access="south-realm"), START + 10)
        legacy = compiled.decide(flow(), START + 10)
        self.assertTrue(north.allow)
        self.assertEqual((north.segment, north.access), (SEGMENT, "north-realm"))
        self.assertFalse(south.allow)
        self.assertEqual(south.segment, "south-lab-north")
        self.assertEqual(south.reason, "destination_not_authorized")
        self.assertFalse(legacy.allow)
        self.assertEqual(legacy.reason, "attribution_unresolved")
        self.assertTrue(legacy.pending)

    def test_unknown_access_and_cross_access_are_distinct(self):
        body = policy.manifest({
            "gateway": NORTH, "release": "rel", "generation": 1, "parent": 0,
            "created_at": START - 10, "from": START, "until": START + 100,
            "segments": segment_rows((SEGMENT, "192.0.2.0/26", "north-realm")),
            "rules": [],
        })
        compiled = policy.CompiledPolicy(body)
        self.assertEqual(compiled.decide(flow(access="west-realm"), START).reason, "unknown_access")
        other = policy.manifest({
            "gateway": NORTH, "release": "rel", "generation": 1, "parent": 0,
            "created_at": START - 10, "from": START, "until": START + 100,
            "segments": segment_rows((SEGMENT, "192.0.2.0/26", "north-realm"),
                                     ("far", "198.18.0.0/24", "far-realm")),
            "rules": [],
        })
        # 归属已登记但不包含该源地址所在的网段。
        self.assertEqual(policy.CompiledPolicy(other).decide(
            flow(source="198.18.0.9", access="north-realm"), START).reason, "access_mismatch")

    def test_legacy_source_resolves_when_only_one_segment_matches(self):
        body = policy.manifest({
            "gateway": NORTH, "release": "rel", "generation": 1, "parent": 0,
            "created_at": START - 10, "from": START, "until": START + 100,
            "segments": segment_rows((SEGMENT, "192.0.2.0/26", "north-realm")),
            "rules": [{"segment": SEGMENT, "endpoint": "render", "from": START, "until": START + 100,
                       "revision": 1, "target": {"host": "compute.training.example",
                                                 "addresses": ["198.51.100.16"], "ports": [443], "pins": [PIN]}}],
        })
        decision = policy.CompiledPolicy(body).decide(flow(source="192.0.2.12"), START + 10)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.attribution, "inferred")
        self.assertEqual(decision.access, "north-realm")

    def test_manifest_rejects_indistinguishable_overlap_but_allows_distinct_access(self):
        base = {
            "gateway": NORTH, "release": "rel", "generation": 1, "parent": 0,
            "created_at": START - 10, "from": START, "until": START + 100, "rules": [],
        }
        with self.assertRaises(codec.Rejected) as raised:
            policy.manifest({**base, "segments": segment_rows(
                (SEGMENT, "192.0.2.0/26", None), ("south-lab-north", "192.0.2.0/26", "south-realm"))})
        self.assertEqual(raised.exception.code, "overlapping_segments")
        allowed = policy.manifest({**base, "segments": segment_rows(
            (SEGMENT, "192.0.2.0/26", "north-realm"), ("south-lab-north", "192.0.2.0/26", "south-realm"))})
        self.assertEqual(len(allowed["segments"]), 2)

    # 发布 ---------------------------------------------------------------

    def test_preview_reports_access_changes_and_draft_rejects_same_class_overlap(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        with self.control.transact(START, writable=False) as tx:
            card = preview.release_diff(tx, item["release"])["gateways"][0]
            self.assertEqual(len(card["segment_changes"]), 2)
            self.assertTrue(all(row["state"] == "added" for row in card["segment_changes"]))
            self.assertTrue(all(row["proposed"]["access"] for row in card["segment_changes"]))

        broken = self.isolated_release(name="same-class")
        broken["grants"][1]["segment"] = "missing"
        with self.control.transact(START) as tx:
            problem = self.failure("not_found", releases_draft, tx, broken)
        self.assertEqual(problem.code, "not_found")

    # 网关裁决与复核 -------------------------------------------------------

    def test_gateway_decides_pair_by_access_and_flag_legacy(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        north = self.sample(START + 20, [flow(access="north-realm")], code=NORTH)["decisions"][0]
        south = self.sample(START + 20, [flow(access="south-realm")], code=NORTH)["decisions"][0]
        legacy = self.sample(START + 20, [flow()], code=NORTH)["decisions"][0]
        self.assertTrue(north["allow"])
        self.assertEqual(north["segment"], SEGMENT)
        self.assertFalse(south["allow"])
        self.assertEqual(south["segment"], "south-lab-north")
        self.assertEqual(south["reason"], "destination_not_authorized")
        self.assertEqual(legacy["reason"], "attribution_unresolved")

    def test_pending_record_is_not_shared_between_classes_and_keeps_scope(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.sample(START + 20, [flow()], code=NORTH)
        self.sample(START + 20, [flow(access="south-realm")], code=NORTH)
        captured = [row for row in self.flush(START + 25)["receipts"] if row["kind"] == "flow"]
        self.assertEqual([row["state"] for row in captured], ["pending", "consistent"])
        with self.control.transact(START + 25, writable=False) as tx:
            pending = [card for card in triage.queue(
                tx, site=None, limit=10, after_rank=0, after_id=0)["open"] if card["code"] == "attribution_pending"]
            self.assertEqual(len(pending), 1)
            card = pending[0]
            self.assertIsNone(card["class"])
            self.assertTrue(card["verify"])
            self.assertEqual(card["context"]["attribution"], "unresolved")
            self.assertEqual(card["context"]["source_prefix"], "192.0.2.0/24")
            self.assertEqual(card["context"]["target_address"], "198.51.100.16")
            # 按班过滤时不会把待核实记录分摊出去。
            classed = triage.queue(tx, site=None, limit=10, after_rank=0, after_id=0,
                                   access="south-realm")["open"]
            self.assertEqual(classed, [])

    def test_late_access_evidence_keeps_observation_and_narrows_scope(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.sample(START + 20, [flow()], code=NORTH)
        self.flush(START + 25)
        with self.control.transact(START + 25) as tx:
            pending = [card for card in triage.queue(
                tx, site=None, limit=10, after_rank=0, after_id=0)["open"] if card["code"] == "attribution_pending"]
            finding_id = pending[0]["id"]
        # 后来的可信接入证据：同一通讯、明确南班归属。
        self.external(START + 30, "deny", flow(access="south-realm"))
        result = self.flush(START + 30)
        linked = [row for row in result["receipts"] if "late_evidence" in row]
        self.assertEqual(len(linked), 1)
        assessment = linked[0]["late_evidence"]
        self.assertEqual(assessment["scope"], "resolved_by_late_access_evidence")
        self.assertEqual(assessment["origin"]["access_provided"], None)
        self.assertEqual(assessment["origin"]["actual"], "deny")
        self.assertEqual(assessment["evidence"]["access"], "south-realm")
        self.assertEqual(assessment["contemporaneous"]["expected"], "deny")
        with self.control.transact(START + 31, writable=False) as tx:
            record = tx.one("SELECT state,assessment FROM attribution_pending WHERE finding_id=?", (finding_id,))
            self.assertEqual(record["state"], "resolved")
            detail = reports.visit(tx, after=0, through=None, limit=10, state=None, gateway=NORTH)
            issue = [row for row in detail["findings"] if row["id"] == finding_id][0]
            self.assertEqual(issue["detail"]["late_evidence"]["access"], "south-realm")
            self.assertEqual(issue["detail"]["actual"], "deny")
            self.assertEqual(issue["detail"]["source_prefix"], "192.0.2.0/24")

    def test_late_evidence_from_other_flow_does_not_reattribute(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.sample(START + 20, [flow()], code=NORTH)
        self.flush(START + 25)
        self.external(START + 30, "allow", flow(access="north-realm", port=8443))
        result = self.flush(START + 30)
        self.assertFalse(any("late_evidence" in row for row in result["receipts"]))
        with self.control.transact(START + 31, writable=False) as tx:
            self.assertEqual(tx.one("SELECT count(*) AS n FROM attribution_pending WHERE state='pending'")["n"], 1)

    def test_coverage_can_be_scoped_by_access(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.flush(START + 20)
        with self.control.transact(START + 60, writable=False) as tx:
            scoped = coverage.confirmed_coverage(tx, NORTH, START, START + 50, endpoint=None, segment=None,
                                                 access="south-realm")
            self.assertEqual([row["segment"] for row in scoped["confirmed_grants"]], ["south-lab-north"])
            self.assertEqual(scoped["confirmed_grants"][0]["access"], "south-realm")
            everything = coverage.confirmed_coverage(tx, NORTH, START, START + 50, endpoint=None, segment=None)
            self.assertEqual({row["segment"] for row in everything["confirmed_grants"]}, {SEGMENT, "south-lab-north"})

    def test_gateway_keeps_explicit_access_but_flags_unresolved(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        with self.nodes[NORTH].transact(START + 20) as tx:
            inspection.capture(tx, KEYS[NORTH], [flow()])
        packets = self.queued(START + 20, NORTH)
        flows = [row["payload"]["flow"] for row in packets if row["payload"]["kind"] == "flow"]
        self.assertEqual(len(flows), 1)
        self.assertNotIn("access", flows[0])
        pending = [row for row in self.send(packets, START + 20)["receipts"] if row["kind"] == "flow"]
        self.assertEqual(pending[0]["state"], "pending")
        stored = pending[0]["expected"]
        self.assertEqual(stored["reason"], "attribution_unresolved")

    def test_evidence_detail_links_late_access_evidence(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.sample(START + 20, [flow()], code=NORTH)
        self.flush(START + 25)
        self.external(START + 30, "deny", flow(access="south-realm"))
        answer = self.flush(START + 30)
        evidence_sequence = [row["sequence"] for row in answer["receipts"] if "late_evidence" in row][0]
        with self.control.transact(START + 31, writable=False) as tx:
            detail = watch.explain(tx, NORTH, evidence_sequence)
            self.assertEqual(detail["attribution_evidence"]["origin_sequence"], 2)
            assessment = detail["attribution_evidence"]["assessment"]
            self.assertEqual(assessment["contemporaneous"]["segment"], "south-lab-north")
            self.assertEqual(assessment["origin"]["access_provided"], None)

    def test_health_marks_directory_ahead_of_approved_grouping(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        self.flush(START + 20)
        with self.control.transact(START + 30, writable=False) as tx:
            row = watch.health_row(tx, inventory.gateway_record(tx, NORTH))
            self.assertEqual(row["access_layout"], "approved_grouping")
        with self.control.transact(START + 30) as tx:
            inventory.register_segment(tx, {
                "code": "north-lab", "gateway": NORTH, "cidr": "192.0.2.0/26",
                "label": "北校区实训网", "access": "north-realm-v2",
            })
        with self.control.transact(START + 31, writable=False) as tx:
            row = watch.health_row(tx, inventory.gateway_record(tx, NORTH))
            self.assertEqual(row["access_layout"], "directory_ahead")
            # 已核准的分组仍用于实际放行判断，未确认的新目录不参与。
            manifest = tx.one("SELECT body FROM deployment WHERE gateway=? AND generation=1", (NORTH,))
            compiled = policy.CompiledPolicy(unpack(manifest["body"]))
            self.assertTrue(compiled.decide(flow(access="north-realm"), START + 32).allow)
            self.assertEqual(compiled.decide(flow(access="north-realm-v2"), START + 32).reason, "unknown_access")

    def test_unknown_access_is_denied_on_gateway_not_pending(self):
        self.replace_segments()
        self.isolated_catalog()
        item = self.isolated_release()
        self.freeze(item)
        generation = self.plan(item["release"])[0]["generation"]
        self.node_apply(self.packet(generation=generation))
        with self.nodes[NORTH].transact(START + 20) as tx:
            verdict = inspection.evaluate(tx, KEYS[NORTH], flow(access="west-realm"))
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["reason"], "unknown_access")


def releases_draft(tx, item):
    from campusguard.control import releases
    return releases.draft(tx, item)
