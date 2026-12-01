from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import checkup, codec as c, courier_cli, wire
from .control import catalog, coverage, evidence, inventory, ledger, preview, releases, reports, review, snapshot, triage, watch
from .gateway import delivery, inspection
from .storage import Storage

PAGE = c.integer(1, 100)
CURSOR = c.integer(0, c.MAX_INT)


def identifier(arg: str):
    try:
        return c.identifier(arg)
    except c.Rejected as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def numeric(validator):
    def parse(arg: str):
        try:
            return validator(int(arg))
        except (ValueError, c.Rejected):
            raise argparse.ArgumentTypeError("整数超出允许范围") from None
    return parse


@dataclass(frozen=True)
class Arguments:
    name: str
    kwargs: dict


def flag(name, **kwargs):
    return Arguments(name, kwargs)


FILE = flag("--input", required=True, help="UTF-8 JSON 文件，使用 - 从标准输入读取")
KEY = flag("--key", type=Path, required=True, help="网关独立的本地通讯密钥")
CODE = flag("code", type=identifier)
GEN = flag("generation", type=numeric(c.seq))
NAME = flag("name", type=identifier)
LIMIT = flag("--limit", type=numeric(PAGE), default=50)
AFTER = flag("--after", type=numeric(CURSOR), default=0)
ID_AFTER = flag("--after", type=identifier, default=None)
THROUGH = flag("--through", type=numeric(CURSOR))
GATEWAY = flag("--gateway", type=identifier)
KEY_DIR = flag("--keys", type=Path, required=True)
SITE = flag("--site", type=identifier)
OUTPUT = flag("--output", type=Path, required=True)


def read(path: str):
    if path == "-":
        return c.parse(sys.stdin.buffer.read(c.MAX_JSON + 1))
    with Path(path).open("rb") as file:
        return c.parse(file.read(c.MAX_JSON + 1))


def text_argument(value):
    try:
        return c.text(180)(value)
    except c.Rejected as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def catalog_upload(tx, args):
    raw = read(args.input)
    if not isinstance(raw, dict):
        raise c.bad("目录需要一个对象")
    gate_list = c.many(lambda value: c.identifier(value.get("code")) if isinstance(value, dict)
                       else c.identifier(value), 0, 30)(raw.get("gateways"))
    keys = {code: wire.read_key(args.keys / (code + ".secret")) for code in gate_list}
    return catalog.provision(tx, raw, keys)


def schedule(tx, args):
    targets = args.gateway
    if targets and len(set(targets)) != len(targets):
        raise c.bad("目标网关重复")
    return releases.schedule(tx, args.name, targets)


def inspect_findings(tx, args):
    return reports.visit(
        tx, after=args.after, through=args.through, limit=args.limit, state=args.state, gateway=args.gateway,
    )


def inspect_history(tx, args):
    return ledger.listing(tx, after=args.after, through=args.through, limit=args.limit, subject=args.subject)


def upload(tx, args):
    return evidence.receive_batch(tx, args.code, read(args.input), wire.read_key(args.key))


def plan_packet(tx, args):
    return releases.packet(tx, args.code, args.generation, wire.read_key(args.key))


def dump_batches(tx, args):
    return delivery.outbox(tx, wire.read_key(args.key), args.limit)


def edit_hold(tx, args):
    return inspection.enter_hold(tx, wire.read_key(args.key))


def capture(tx, args):
    return inspection.capture(tx, wire.read_key(args.key), read(args.input))


def capture_external(tx, args):
    return inspection.ingest_decisions(tx, wire.read_key(args.key), read(args.input))


def apply_packet(tx, args):
    message = read(args.input)
    return delivery.apply(tx, message, wire.read_key(args.key), refuse=args.refuse)


def confirm(tx, args):
    return delivery.synchronize(tx, read(args.input), wire.read_key(args.key))


@dataclass(frozen=True)
class Command:
    run: object
    help: str
    args: tuple[Arguments, ...]
    writable: bool = False


CONTROL = {
    "catalog-import": Command(catalog_upload, "整批登记网关、网段和合作服务", (FILE, KEY_DIR), True),
    "gateway-list": Command(lambda t, a: inventory.overview(t, a.site, a.after or "", a.limit),
                            "查看教学点网关及待生效计划", (SITE, ID_AFTER, LIMIT)),
    "gateway-label": Command(lambda t, a: catalog.edit_gateway_label(t, a.code, a.label),
                             "修订网关显示名称", (CODE, flag("label", type=text_argument)), True),
    "endpoint-update": Command(lambda t, a: inventory.register_endpoint(t, read(a.input)),
                               "登记合作服务的下一版本", (FILE,), True),
    "endpoint-list": Command(lambda t, a: catalog.list_endpoints(t, a.after or "", a.limit, a.include_retired),
                             "列出合作服务及其当前版本", (ID_AFTER, LIMIT, flag("--include-retired", action="store_true"))),
    "endpoint-history": Command(lambda t, a: catalog.revision_history(t, a.code, a.after, a.limit),
                                "查询服务历史地址和证书指纹", (CODE, AFTER, LIMIT)),
    "retire": Command(lambda t, a: inventory.retire(t, a.kind, a.code),
                      "停用未被活动策略使用的登记对象",
                      (flag("kind", choices=("gateway", "segment", "endpoint")), CODE), True),
    "draft": Command(lambda t, a: releases.draft(t, read(a.input)),
                     "冻结课程网段及合作服务的发布计划", (FILE,), True),
    "preview": Command(lambda t, a: preview.release_diff(t, a.name),
                       "查看计划与已确认策略差异及阻塞原因", (NAME,)),
    "probe": Command(lambda t, a: preview.probes(t, a.name, a.code, read(a.input)),
                     "使用合成通讯场景比对当前与待发策略", (NAME, CODE, FILE)),
    "review": Command(lambda t, a: review.summary(t, a.name, a.code),
                      "查询计划复核范围及需对照的摘要", (NAME, CODE)),
    "approve": Command(lambda t, a: review.approve(t, read(a.input)),
                       "登记拟发布计划的复核决定", (FILE,), True),
    "withdraw-review": Command(lambda t, a: review.withdraw(t, a.name, a.code, a.reason),
                               "收回尚未开始交付的复核", (NAME, CODE, flag("reason", type=text_argument)), True),
    "review-history": Command(lambda t, a: review.past(t, a.name, a.code, a.after, a.limit),
                              "列出历史复核及撤销", (NAME, CODE, AFTER, LIMIT)),
    "schedule": Command(schedule, "分配网关下发代际", (NAME, flag("--gateway", action="append", type=identifier)), True),
    "packet": Command(plan_packet, "导出签名的完整策略", (CODE, GEN, KEY)),
    "status": Command(lambda t, a: releases.latest(t, a.code), "查看实际确认与待下发状态", (CODE,)),
    "upload": Command(upload, "收录网关报文并回送签名收录凭证", (CODE, FILE, KEY), True),
    "receipt": Command(lambda t, a: reports.describe_receipt(t, a.code, a.sequence),
                       "查询一次收录及裁决", (CODE, flag("sequence", type=numeric(c.seq)))),
    "evidence-detail": Command(lambda t, a: watch.explain(t, a.code, a.sequence),
                               "核对同一收录报文与其例外或发布结果", (CODE, flag("sequence", type=numeric(c.seq)))),
    "fleet": Command(lambda t, a: watch.fleet(t, site=a.site, after=a.after or "", limit=a.limit,
                                             include_retired=a.include_retired),
                     "按站点检查生效策略、确认延迟与心跳新鲜度",
                     (SITE, ID_AFTER, LIMIT, flag("--include-retired", action="store_true"))),
    "delivery-chain": Command(lambda t, a: watch.chain(t, a.code, a.generation),
                              "追查一次下发的复核和确认", (CODE, GEN)),
    "delivery-history": Command(lambda t, a: watch.timeline(t, a.code, after=a.after, limit=a.limit),
                                "查看策略代际及关联收录序号", (CODE, AFTER, LIMIT)),
    "coverage": Command(lambda t, a: coverage.confirmed_coverage(t, a.code, a.start, a.end,
                                                                endpoint=a.endpoint, segment=a.segment,
                                                                access=a.access),
                        "对照一段时间内已确认的策略期限和网段访问范围",
                        (CODE, flag("start", type=numeric(c.stamp)), flag("end", type=numeric(c.stamp)),
                         flag("--endpoint", type=identifier), flag("--segment", type=identifier),
                         flag("--access", type=identifier))),
    "arrivals": Command(lambda t, a: coverage.arrival_progress(t, a.code, a.after, a.through, a.limit),
                        "按收录序号查看观测与到达时刻", (CODE, AFTER, THROUGH, LIMIT)),
    "findings": Command(inspect_findings, "增量查阅通讯例外", (
        AFTER, THROUGH, LIMIT, GATEWAY, flag("--state", choices=("open", "closed")),
    )),
    "triage": Command(lambda t, a: triage.queue(t, site=a.site, limit=a.limit, after_rank=a.rank,
                                                after_id=a.after, access=a.access, unassigned=a.unassigned),
                      "按网络暴露程度查看待处置记录",
                      (SITE, LIMIT, AFTER, flag("--rank", type=numeric(c.integer(0, 3)), default=0),
                       flag("--access", type=identifier), flag("--unassigned", action="store_true"))),
    "triage-review": Command(lambda t, a: triage.review_batch(t, read(a.input)),
                             "登记一批例外的初步复核结论", (FILE,), True),
    "resolve": Command(lambda t, a: reports.close(t, a.number, a.reason, gateway=a.gateway),
                       "登记例外处置结论", (
                           flag("number", type=numeric(c.seq)), flag("reason", type=text_argument), GATEWAY,
                       ), True),
    "summary": Command(lambda t, a: reports.overview(t, a.code, a.start, a.end), "查询指定时间段收录与例外", (
        CODE, flag("start", type=numeric(c.stamp)), flag("end", type=numeric(c.stamp)),
    )),
    "checkup-request": Command(lambda t, a: checkup.request(t, a.code, wire.read_key(a.key), a.purpose, a.lifetime),
                               "发出限时的网关状态核对",
                               (CODE, KEY, flag("--purpose", choices=("delivery", "archive"), default="delivery"),
                                flag("--lifetime", default=600, type=numeric(c.integer(60, checkup.CHALLENGE_MAX)))), True),
    "checkup-verify": Command(lambda t, a: checkup.verify(t, read(a.input), wire.read_key(a.key)),
                              "验证一次实时状态证明并记录对比结果", (FILE, KEY), True),
    "checkup-prune": Command(lambda t, a: checkup.prune(t, through=a.deadline, limit=a.limit),
                             "清理未得到答复且已过期的状态请求",
                             (flag("deadline", type=numeric(c.stamp)), LIMIT), True),
    "audit": Command(inspect_history, "按控制端操作流水增量复核", (AFTER, THROUGH, LIMIT, flag("--subject", type=identifier))),
}
GATEWAY_COMMANDS = {
    "enroll": Command(lambda t, a: delivery.enroll(t, a.code, wire.read_key(a.key)), "登记本地网关及通讯密钥", (CODE, KEY), True),
    "status": Command(lambda t, a: delivery.view(delivery.verify_appliance(t, wire.read_key(a.key))),
                      "查看本地策略代际和收录进度", (KEY,)),
    "apply": Command(apply_packet, "核对并应用收到的策略，或登记明确拒绝",
                     (FILE, KEY, flag("--refuse", action="store_true")), True),
    "evaluate": Command(lambda t, a: inspection.evaluate(t, wire.read_key(a.key), read(a.input)),
                        "给出当前策略对一条通讯元数据的裁决", (FILE, KEY), True),
    "sample": Command(capture, "以实际策略裁决一批合成通讯并保留签名证据", (FILE, KEY), True),
    "record": Command(capture_external, "收录受信任执行端提供的实际通讯裁决", (FILE, KEY), True),
    "heartbeat": Command(lambda t, a: inspection.heartbeat(t, wire.read_key(a.key)),
                         "确认本地已见代际及运行状态", (KEY,), True),
    "hold": Command(edit_hold, "关闭本地放行直至成功应用下一版策略", (KEY,), True),
    "checkup-reply": Command(lambda t, a: checkup.respond(t, read(a.input), wire.read_key(a.key)),
                             "在当前网关签出与请求关联的状态证明", (FILE, KEY), True),
    "outbox": Command(dump_batches, "导出尚未确认收录的报文", (KEY, LIMIT)),
    "confirm": Command(confirm, "核验收录凭证并清理本地已上传报文", (KEY, FILE), True),
}


def parser():
    command = argparse.ArgumentParser(description="实训网络出站策略与通讯证据工具")
    modes = command.add_subparsers(dest="mode", required=True)
    keys = modes.add_parser("new-key", help="创建一个新的网关密钥文件")
    keys.add_argument("output", type=Path)
    for name, operations in (("control", CONTROL), ("gateway", GATEWAY_COMMANDS)):
        parser = modes.add_parser(name, help="控制端操作" if name == "control" else "网关操作")
        parser.add_argument("--db", required=True, type=Path)
        actions = parser.add_subparsers(dest="action", required=True)
        actions.add_parser("init", help="初始化本地数据库")
        for action, definition in operations.items():
            current = actions.add_parser(action, help=definition.help)
            for arg in definition.args:
                current.add_argument(arg.name, **arg.kwargs)
            current.set_defaults(definition=definition)
        if name == "control":
            actions.add_parser("inspect-archive", help="核验存档结构、策略指纹和收录进度")
            backup = actions.add_parser("backup", help="生成新的控制端一致性存档")
            backup.add_argument(OUTPUT.name, **OUTPUT.kwargs)
    courier_cli.register(modes, identifier, numeric(c.seq), numeric(PAGE))
    return command


def execute(args, now: int):
    if args.mode == "exchange":
        return courier_cli.run(args, now)
    if args.mode == "new-key":
        wire.make_key(args.output)
        return {"written": True}
    store = Storage(args.db, args.mode)
    if args.action == "init":
        store.initialize()
        return {"initialized": args.mode}
    if args.action == "inspect-archive":
        return snapshot.inspect(args.db)
    if args.action == "backup":
        return snapshot.backup(store, args.output)
    definition = args.definition
    with store.transact(now, writable=definition.writable) as tx:
        return definition.run(tx, args)


def main(argv=None) -> int:
    os.umask(0o077)
    args = parser().parse_args(argv)
    try:
        result = execute(args, int(time.time()))
        print(c.dump(result))
    except c.Rejected as error:
        print(c.dump(error.payload()), file=sys.stderr)
        return 2
    except (OSError, sqlite3.DatabaseError):
        print(c.dump({"error": {"code": "local_io", "message": "无法读取或保存本地资源"}}), file=sys.stderr)
        return 1
    return 0
