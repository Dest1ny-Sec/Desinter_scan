import sqlite3
import json
import os
import time
from datetime import datetime


import random as _random

def _retry_on_lock(func):
    """SQLite 并发锁重试装饰器 — 12 次重试 + 随机抖动"""
    def wrapper(*args, **kwargs):
        for attempt in range(12):
            try:
                return func(*args, **kwargs)
            except sqlite3.OperationalError as e:
                if "locked" in str(e) and attempt < 11:
                    delay = 0.1 * (2 ** min(attempt, 6)) + _random.uniform(0, 0.3)
                    time.sleep(delay)
                    continue
                raise
        return None
    return wrapper


class Database:
    def __init__(self, db_path: str, target_root: str):
        self.db_path = db_path
        self.target_root = target_root
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(db_path, timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA wal_autocheckpoint=1000")
        self._init_tables()

    def _init_tables(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_root TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                asset_value TEXT NOT NULL,
                source_agent TEXT NOT NULL,
                extra TEXT DEFAULT '{}',
                discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(target_root, asset_type, asset_value)
            );
            CREATE TABLE IF NOT EXISTS scan_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_root TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                summary TEXT DEFAULT '',
                started_at TIMESTAMP,
                finished_at TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS callback_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_root TEXT NOT NULL,
                asset_value TEXT NOT NULL,
                action_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                result TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(target_root, asset_value, action_name)
            );
            CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(target_root, asset_type);
            CREATE INDEX IF NOT EXISTS idx_assets_source ON assets(source_agent);
            CREATE INDEX IF NOT EXISTS idx_scan_target ON scan_log(target_root);
            CREATE INDEX IF NOT EXISTS idx_callback_target ON callback_log(target_root);
        """)
        self.conn.commit()

    @_retry_on_lock
    def save_asset(self, asset_type: str, asset_value: str, source_agent: str,
                   extra: dict | None = None) -> bool:
        """写入资产，返回 True=新增 False=已存在"""
        extra_json = json.dumps(extra or {}, ensure_ascii=False)
        try:
            self.conn.execute(
                "INSERT INTO assets (target_root, asset_type, asset_value, source_agent, extra) VALUES (?,?,?,?,?)",
                (self.target_root, asset_type, asset_value, source_agent, extra_json)
            )
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    @_retry_on_lock
    def save_assets_batch(self, rows: list[tuple]) -> int:
        """批量写入，返回新增数量 [[type, value, source, extra], ...]"""
        count = 0
        data = []
        for asset_type, asset_value, source_agent, extra in rows:
            extra_json = json.dumps(extra or {}, ensure_ascii=False)
            data.append((self.target_root, asset_type, asset_value, source_agent, extra_json))
        try:
            self.conn.executemany(
                "INSERT INTO assets (target_root, asset_type, asset_value, source_agent, extra) VALUES (?,?,?,?,?)",
                data
            )
            self.conn.commit()
            count = len(data)
        except sqlite3.IntegrityError:
            # executemany on conflict: fall back to individual inserts
            for asset_type, asset_value, source_agent, extra in rows:
                if self.save_asset(asset_type, asset_value, source_agent, extra):
                    count += 1
        return count

    def get_assets(self, asset_type: str | None = None,
                   source_agent: str | None = None) -> list[dict]:
        """查询资产"""
        sql = "SELECT * FROM assets WHERE target_root = ?"
        params = [self.target_root]
        if asset_type:
            sql += " AND asset_type = ?"
            params.append(asset_type)
        if source_agent:
            sql += " AND source_agent = ?"
            params.append(source_agent)
        sql += " ORDER BY discovered_at DESC"
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def get_asset_values(self, asset_type: str) -> list[str]:
        """只取资产值列表"""
        rows = self.conn.execute(
            "SELECT asset_value FROM assets WHERE target_root=? AND asset_type=?",
            (self.target_root, asset_type)
        ).fetchall()
        return [r["asset_value"] for r in rows]

    def get_asset_count(self) -> dict:
        """按类型统计"""
        rows = self.conn.execute(
            "SELECT asset_type, COUNT(*) as cnt FROM assets WHERE target_root=? GROUP BY asset_type",
            (self.target_root,)
        ).fetchall()
        return {r["asset_type"]: r["cnt"] for r in rows}

    def get_all_assets(self) -> list[dict]:
        """获取全部资产"""
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM assets WHERE target_root=? ORDER BY asset_type, id",
            (self.target_root,)
        ).fetchall()]

    # ---- scan_log ----
    @_retry_on_lock
    def log_start(self, agent_name: str):
        self.conn.execute(
            "INSERT INTO scan_log (target_root, agent_name, status, started_at) VALUES (?,?,?,?)",
            (self.target_root, agent_name, "running", datetime.now().isoformat())
        )
        self.conn.commit()

    @_retry_on_lock
    def log_finish(self, agent_name: str, status: str, summary: str = ""):
        self.conn.execute(
            "UPDATE scan_log SET status=?, summary=?, finished_at=? "
            "WHERE id=(SELECT id FROM scan_log WHERE target_root=? AND agent_name=? AND status='running' "
            "ORDER BY id DESC LIMIT 1)",
            (status, summary, datetime.now().isoformat(), self.target_root, agent_name)
        )
        self.conn.commit()

    @_retry_on_lock
    def log_skip(self, agent_name: str, reason: str = "disabled"):
        self.conn.execute(
            "INSERT INTO scan_log (target_root, agent_name, status, summary) VALUES (?,?,?,?)",
            (self.target_root, agent_name, "skipped", reason)
        )
        self.conn.commit()

    def agent_finished(self, agent_name: str) -> bool:
        r = self.conn.execute(
            "SELECT COUNT(*) as c FROM scan_log WHERE target_root=? AND agent_name=? AND status='success'",
            (self.target_root, agent_name)
        ).fetchone()
        return r["c"] > 0

    def get_logs(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM scan_log WHERE target_root=? ORDER BY id",
            (self.target_root,)
        ).fetchall()]

    # ---- callback_log (去重) ----
    def action_done(self, asset_value: str, action_name: str) -> bool:
        r = self.conn.execute(
            "SELECT COUNT(*) as c FROM callback_log WHERE target_root=? AND asset_value=? AND action_name=? AND status IN ('queued', 'done')",
            (self.target_root, asset_value, action_name)
        ).fetchone()
        return r["c"] > 0

    @_retry_on_lock
    def action_log(self, asset_value: str, action_name: str, status: str = "queued", result: str = ""):
        try:
            self.conn.execute(
                "INSERT INTO callback_log (target_root, asset_value, action_name, status, result) VALUES (?,?,?,?,?)",
                (self.target_root, asset_value, action_name, status, result)
            )
        except sqlite3.IntegrityError:
            # 已存在则更新
            self.conn.execute(
                "UPDATE callback_log SET status=?, result=? WHERE target_root=? AND asset_value=? AND action_name=?",
                (status, result, self.target_root, asset_value, action_name)
            )
        self.conn.commit()

    def close(self):
        self.conn.close()
