from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from support import FIXTURE, NORTH, flow


def check(flag, message):
    if not flag:
        raise RuntimeError(message)


class Exercise:
    def __init__(self, root):
        self.root = root
        self.control = root / "control.sqlite"
        self.edge = root / "gateway.sqlite"
        self.keys = root / "keys"
        self.keys.mkdir()
        self.sandbox = root / "exchange"
        self.sandbox.mkdir()
        self.key = self.keys / "north-edge.secret"

    def call(self, *args):
        result = subprocess.run([sys.executable, "-B", "-m", "campusguard", *map(str, args)],
                                check=True, capture_output=True, text=True, timeout=8)
        return json.loads(result.stdout)

    def dump(self, filename, value):
        path = self.root / filename
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def ctl(self, *args):
        return self.call("control", "--db", self.control, *args)

    def node(self, *args):
        return self.call("gateway", "--db", self.edge, *args, "--key", self.key)

    def exchange(self, action, role, *args):
        return self.call("exchange", action, "--db", self.control if role == "control" else self.edge,
                         "--key", self.key, *args)

    def setup(self):
        self.ctl("init")
        self.call("gateway", "--db", self.edge, "init")
        self.call("new-key", self.key)
        self.call("new-key", self.keys / "south-edge.secret")
        ready = self.ctl("catalog-import", "--input", FIXTURE, "--keys", self.keys)
        check(len(ready["gateways"]) == 2, "课程目录缺少校区网关")
        check(self.node("enroll", NORTH)["generation"] == 0, "网关初始状态有未授权策略")

    def release(self):
        now = int(time.time())
        item = {
            "release": "training-week", "note": "校企课程当日通讯",
            "from": now - 30, "until": now + 300,
            "targets": [NORTH],
            "grants": [{"segment": "north-lab", "endpoint": "render-service", "from": now - 5, "until": now + 240}],
        }
        self.ctl("draft", "--input", self.dump("training.json", item))
        review = self.ctl("review", item["release"], NORTH)
        approved = {"release": item["release"], "gateway": NORTH, "reviewer": "网安值班", "rationale": "已核对课期",
                    "approval_digest": review["approval_digest"]}
        self.ctl("approve", "--input", self.dump("approve.json", approved))
        plan = self.ctl("schedule", item["release"])["deliveries"][0]
        check(plan["state"] == "pending", "策略未经网关收录已确认")
        exported = self.exchange("send-plan", "control", NORTH, plan["generation"], "--folder", self.sandbox)
        self.exchange("take-plan", "gateway", "--input", exported["path"])
        status = self.ctl("status", NORTH)
        check(status["deployments"][0]["state"] == "pending", "控制端未收到有效确认")
        return plan

    def isolated_release(self):
        """两个班级共用一个地址段，但登记为不同的接入归属。"""
        now = int(time.time())
        catalog = json.loads(FIXTURE.read_text(encoding="utf-8"))
        catalog["segments"] = [
            {"code": "north-lab", "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "北校区样例实训网",
             "access": "north-realm"},
            {"code": "south-lab-north", "gateway": NORTH, "cidr": "192.0.2.0/26", "label": "南校区隔离实训网",
             "access": "south-realm"},
        ]
        self.ctl("catalog-import", "--input", self.dump("isolated-catalog.json", catalog), "--keys", self.keys)
        item = {
            "release": "isolated-week", "note": "隔离网段共用地址",
            "from": now - 30, "until": now + 300,
            "targets": [NORTH],
            "grants": [
                {"segment": "north-lab", "endpoint": "render-service", "from": now - 5, "until": now + 240},
                {"segment": "south-lab-north", "endpoint": "course-files", "from": now - 5, "until": now + 240},
            ],
        }
        self.ctl("draft", "--input", self.dump("isolated.json", item))
        card = self.ctl("review", item["release"], NORTH)
        self.ctl("approve", "--input", self.dump("isolated-approve.json", {
            "release": item["release"], "gateway": NORTH, "reviewer": "网安值班", "rationale": "已核对隔离证据",
            "approval_digest": card["approval_digest"],
        }))
        plan = self.ctl("schedule", item["release"])["deliveries"][0]
        exported = self.exchange("send-plan", "control", NORTH, plan["generation"], "--folder", self.sandbox)
        self.exchange("take-plan", "gateway", "--input", exported["path"])
        return plan

    def transfer(self):
        permitted = self.node("sample", "--input", self.dump("samples.json", [flow(), flow(tls_verified=False)]))
        check([x["allow"] for x in permitted["decisions"]] == [True, False], "未区分已核实的 TLS 会话与未核实的会话")
        self.node("record", "--input", self.dump("outside.json", [
            {"actual": "allow", "flow": flow(address="198.51.100.190")},
        ]))
        self.node("heartbeat")
        batch = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        sent = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        sent_again = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        check(sent_again["replayed"] == batch["count"], "重复上传添加了新证据")
        finished = self.exchange("take-confirmation", "gateway", "--input", sent["path"])
        check(finished["remaining"] == 0, "收录证明未清理本地缓存")
        return finished

    def isolation_pair(self):
        """两条通讯地址和目的端完全一致，只有可信接入归属不同。"""
        sample = flow()
        verdicts = {}
        for access in ("north-realm", "south-realm"):
            result = self.node("sample", "--input", self.dump(
                "pair-%s.json" % access, [{**sample, "access": access}],
            ))
            verdicts[access] = result["decisions"][0]
        check(verdicts["north-realm"]["allow"], "北班渲染服务未按隔离归属放行")
        check(not verdicts["south-realm"]["allow"], "同一地址却按相同归属放行")
        check(verdicts["north-realm"]["segment"] == "north-lab", "北班通讯未落在渲染服务网段")
        check(verdicts["south-realm"]["segment"] == "south-lab-north", "南班通讯未认领到资料库网段")
        check(verdicts["south-realm"]["reason"] == "destination_not_authorized",
              "南班通讯未按单独复核的资料库策略判定")
        legacy = self.node("sample", "--input", self.dump("pair-legacy.json", [sample]))["decisions"][0]
        check(legacy["reason"] == "attribution_unresolved" and not legacy["allow"],
              "旧采集端仅有源地址时未标为待核实")
        outside = self.node("sample", "--input", self.dump(
            "pair-outside.json", [{**sample, "access": "west-realm"}],
        ))["decisions"][0]
        check(outside["reason"] == "unknown_access", "未登记的接入归属仍被接受")
        # 执行端上报的实际放行与网关参考裁决不一致，用于按班复核。
        self.node("record", "--input", self.dump("pair-south-actual.json", [
            {"actual": "allow", "flow": {**sample, "access": "south-realm"}},
        ]))
        batch = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        queue = self.ctl("triage", "--site", "north-school")["open"]
        pending = [card for card in queue if card["code"] == "attribution_pending"]
        check(len(pending) == 1, "缺少待核实记录")
        check(pending[0]["class"] is None, "待核实记录被分摊给某个班级")
        check(pending[0]["context"]["attribution"] == "unresolved", "待核实记录未标明无法认定")
        classed = {card["code"]: card["class"] for card in queue}
        check(classed.get("unexpected_allow") == "south-realm", "南班通讯未按接入归属归档")
        return {
            "north": {key: verdicts["north-realm"][key] for key in ("allow", "segment", "access")},
            "south": {key: verdicts["south-realm"][key] for key in ("allow", "segment", "access")},
            "legacy": legacy["reason"],
            "pending": pending[0]["context"]["attribution"],
        }

    def verify(self, plan, synchronization):
        chain = self.ctl("delivery-chain", NORTH, plan["generation"])
        check(chain["delivery"]["state"] == "applied" and chain["receipt"]["sequence"] == 1, "缺少关联的真实收录")
        findings = self.ctl("triage", "--site", "north-school")["open"]
        check(len(findings) == 1 and findings[0]["code"] == "unexpected_allow", "未发现实际裁决偏差")
        check(findings[0]["context"]["source_prefix"] == "192.0.2.0/24", "报告中的源地址未做网段化")
        self.ctl("resolve", findings[0]["id"], "已对照课程访问策略")
        check(not self.ctl("triage")["open"], "已处理异常仍显示在开放队列")
        archive = self.root / "before-backup.sqlite"
        report = self.ctl("backup", "--output", archive)
        inspected = self.call("control", "--db", archive, "inspect-archive")
        check(report["counts"] == inspected["counts"], "备份内容与一致性检查结果不符")
        return {
            "confirmed_generation": chain["delivery"]["generation"],
            "accepted_packets": synchronization["acknowledged"],
            "finding": findings[0]["code"],
            "source_prefix": findings[0]["context"]["source_prefix"],
            "archive_evidence_count": inspected["counts"]["receipt"],
        }


def main():
    with tempfile.TemporaryDirectory() as folder:
        scenario = Exercise(Path(folder))
        scenario.setup()
        release = scenario.release()
        synchronization = scenario.transfer()
        verified = scenario.verify(release, synchronization)
        isolated = scenario.isolated_release()
        check(isolated["state"] == "pending", "隔离策略未经网关确认")
        pair = scenario.isolation_pair()
        print(json.dumps({**verified, "isolation": pair}, ensure_ascii=False))


if __name__ == "__main__":
    main()
