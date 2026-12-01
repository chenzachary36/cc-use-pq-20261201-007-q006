from __future__ import annotations

import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from .. import codec as c
from ..storage import VERSIONS, Storage, unpack

TRACKED_TABLES = ("gateway", "segment", "endpoint", "destination", "release", "deployment", "receipt", "finding",
                  "attribution_pending", "history", "review", "checkup")


def verify(db: sqlite3.Connection) -> dict:
    db.row_factory = sqlite3.Row
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version != VERSIONS["control"]:
        raise c.Rejected("wrong_database", "存档不是受支持的控制端数据库")
    if [row[0] for row in db.execute("PRAGMA quick_check")] != ["ok"]:
        raise c.Rejected("invalid_archive", "存档完整性检查未通过")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise c.Rejected("invalid_archive", "存档存在不完整的引用")
    sizes = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in TRACKED_TABLES}
    broken = db.execute(
        "SELECT g.code FROM gateway g LEFT JOIN deployment d ON d.gateway=g.code AND d.state='applied' "
        "WHERE d.generation IS NOT g.active_plan LIMIT 1",
    ).fetchone()
    if broken is not None:
        raise c.Rejected("invalid_archive", "活动策略引用与发布账本冲突")
    broken = db.execute(
        "SELECT g.code FROM gateway g LEFT JOIN receipt r ON r.gateway=g.code "
        "GROUP BY g.code HAVING count(r.sequence)<>g.stream_head "
        "OR coalesce(max(r.sequence),0)<>g.stream_head LIMIT 1",
    ).fetchone()
    if broken is not None:
        raise c.Rejected("invalid_archive", "收录历史与网关序号有缺口")
    for row in db.execute("SELECT body,digest FROM deployment"):
        if c.digest(unpack(row["body"])) != row["digest"]:
            raise c.Rejected("invalid_archive", "存档中存在摘要不一致的已下发策略")
    floor = db.execute("SELECT tick FROM clock WHERE id=1").fetchone()
    history = db.execute("SELECT coalesce(max(id),0) FROM history").fetchone()
    return {"schema": version, "counts": sizes, "clock_floor": floor[0], "history_through": history[0]}


def inspect(path: Path) -> dict:
    location = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(location, uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return verify(db)


def backup(store: Storage, target: Path) -> dict:
    if store.path.resolve() == target.resolve():
        raise c.Rejected("archive_path", "存档需要不同的文件路径")
    if target.exists() or target.is_symlink():
        raise c.Rejected("archive_exists", "存档目标已存在")
    started = time.monotonic()

    def progress(_result: int, _remaining: int, _total: int):
        if time.monotonic() - started > 40:
            raise c.Rejected("archive_timeout", "备份未及时完成，请稍后重试")

    with tempfile.TemporaryDirectory(prefix=".campusguard-", dir=target.parent) as stage:
        draft = Path(stage) / "snapshot.sqlite"
        os.close(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with closing(store.connect()) as src, closing(sqlite3.connect(draft)) as out:
            if src.execute("PRAGMA user_version").fetchone()[0] != VERSIONS["control"]:
                raise c.Rejected("wrong_database", "需要已初始化的控制端数据库")
            src.backup(out, pages=64, progress=progress, sleep=0.05)
            out.execute("PRAGMA journal_mode=DELETE")
            result = verify(out)
        with draft.open("rb") as synced:
            os.fsync(synced.fileno())
        try:
            os.link(draft, target, follow_symlinks=False)
        except FileExistsError:
            raise c.Rejected("archive_exists", "存档目标已存在") from None
    return {"archive": str(target), **result}
