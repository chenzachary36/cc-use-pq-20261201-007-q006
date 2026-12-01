from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import codec as c

VERSIONS = {"control": 4101, "gateway": 4201}


@dataclass(frozen=True)
class Tx:
    db: sqlite3.Connection
    now: int

    def run(self, statement: str, params: tuple = ()) -> sqlite3.Cursor:
        return self.db.execute(statement, params)

    def one(self, statement: str, params: tuple = ()) -> sqlite3.Row | None:
        return self.run(statement, params).fetchone()

    def rows(self, statement: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.run(statement, params).fetchall()


class Storage:
    def __init__(self, path: Path, role: str):
        self.path = Path(path)
        self.role = role
        self.version = VERSIONS[role]

    def connect(self, *, create: bool = False):
        mode = "rwc" if create else "rw"
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=" + mode, uri=True, isolation_level=None, timeout=3)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=3000")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
        except BaseException:
            db.close()
            raise
        return db

    def initialize(self):
        db = self.connect(create=True)
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, self.version}:
                raise c.Rejected("wrong_database", "该路径不是对应角色的数据库")
            db.execute("PRAGMA journal_mode=WAL")
            sql = Path(__file__).with_name(self.role).joinpath("schema.sql").read_text(encoding="utf-8")
            db.executescript("BEGIN IMMEDIATE;\n" + sql)
            db.execute(f"PRAGMA user_version={self.version}")
            db.commit()
        finally:
            db.close()

    @contextmanager
    def transact(self, now: int, *, writable: bool = True):
        current = c.stamp(now)
        db = self.connect()
        try:
            actual = db.execute("PRAGMA user_version").fetchone()[0]
            if actual != self.version:
                raise c.Rejected("wrong_database", "数据库须初始化为对应角色")
            db.execute("BEGIN IMMEDIATE" if writable else "BEGIN")
            if not writable:
                db.execute("PRAGMA query_only=ON")
            prior = db.execute("SELECT tick FROM clock WHERE id=1").fetchone()
            if current < prior["tick"] and writable:
                raise c.Rejected("clock_regression", "系统时钟比上次已写入的时刻早")
            effective = max(current, prior["tick"])
            if writable and current > prior["tick"]:
                db.execute("UPDATE clock SET tick=? WHERE id=1", (current,))
            yield Tx(db, effective)
            db.commit()
        except sqlite3.OperationalError as error:
            code = getattr(error, "sqlite_errorcode", 0) & 0xFF
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise c.Rejected("store_busy", "数据库正在处理另一次写入，请重试") from None
            raise
        finally:
            db.close()


def unpack(value: str):
    return c.parse(value.encode("utf-8"))
