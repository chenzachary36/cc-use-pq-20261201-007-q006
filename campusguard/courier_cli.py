from __future__ import annotations

from pathlib import Path

from . import codec as c, exchange, wire
from .storage import Storage


def register(modes, identifier, generation, limit) -> None:
    mode = modes.add_parser("exchange", help="以受限文件交接策略、网关报文和收录凭证")
    operations = mode.add_subparsers(dest="action", required=True)
    shapes = {
        "send-plan": ("向交换目录导出策略", "control", False, True),
        "take-plan": ("从交换目录收取策略", "gateway", True, False),
        "send-reports": ("导出尚未确认的网关报文", "gateway", False, True),
        "take-reports": ("收录网关报文并写出收录凭证", "control", True, True),
        "take-confirmation": ("收取签名凭证并确认本地队列", "gateway", True, False),
    }
    for action, (label, role, requires_input, requires_output) in shapes.items():
        command = operations.add_parser(action, help=label)
        command.add_argument("--db", type=Path, required=True)
        command.add_argument("--key", type=Path, required=True)
        if requires_input:
            command.add_argument("--input", type=Path, required=True)
        if requires_output:
            command.add_argument("--folder", type=Path, required=True)
        if action == "send-plan":
            command.add_argument("code", type=identifier)
            command.add_argument("generation", type=generation)
        if action == "take-plan":
            command.add_argument("--refuse", action="store_true")
        if action == "send-reports":
            command.add_argument("--limit", type=limit, default=50)
        command.set_defaults(role=role)


def run(args, now: int):
    store = Storage(args.db, args.role)
    key = wire.read_key(args.key)
    if args.action == "send-plan":
        return exchange.outbound_plan(store, args.folder, key, now, args.code, args.generation)
    if args.action == "take-plan":
        return exchange.inbound_plan(store, args.input, key, now, refuse=args.refuse)
    if args.action == "send-reports":
        return exchange.outbound_observations(store, args.folder, key, now, args.limit)
    if args.action == "take-reports":
        return exchange.inbound_observations(store, args.input, args.folder, key, now)
    if args.action != "take-confirmation":
        raise c.bad("未知的文件交接操作")
    return exchange.inbound_confirmation(store, args.input, key, now)
