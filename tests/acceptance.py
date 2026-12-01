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
        print(json.dumps(scenario.verify(release, synchronization), ensure_ascii=False))


if __name__ == "__main__":
    main()
