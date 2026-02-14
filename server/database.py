import sqlite3
import time
import threading
from contextlib import contextmanager


_local = threading.local()


class Database:
    """
    SQLite backend for the key system. Thread-safe through per-thread
    connections. Keeps things simple -- no ORM overhead, just raw queries
    behind a clean interface.
    """

    def __init__(self, db_path: str = "keys.db"):
        self._db_path = db_path
        self._init_tables()

    def _get_conn(self) -> sqlite3.Connection:
        if not hasattr(_local, "conn") or _local.conn is None:
            _local.conn = sqlite3.connect(self._db_path)
            _local.conn.row_factory = sqlite3.Row
            _local.conn.execute("PRAGMA journal_mode=WAL")
        return _local.conn

    @contextmanager
    def _cursor(self):
        conn = self._get_conn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()

    def _init_tables(self):
        with self._cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS license_keys (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    key         TEXT UNIQUE NOT NULL,
                    hwid_hash   TEXT,
                    created_at  INTEGER NOT NULL,
                    expires_at  INTEGER NOT NULL,
                    redeemed    INTEGER DEFAULT 0,
                    redeemed_at INTEGER,
                    created_by  TEXT,
                    note        TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS auth_logs (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    key        TEXT,
                    hwid_hash  TEXT,
                    ip_addr    TEXT,
                    action     TEXT NOT NULL,
                    status     TEXT NOT NULL,
                    timestamp  INTEGER NOT NULL,
                    detail     TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS rate_limits (
                    ip_addr    TEXT NOT NULL,
                    timestamp  INTEGER NOT NULL
                )
            """)
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_keys_key ON license_keys(key)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_keys_hwid ON license_keys(hwid_hash)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_ip ON rate_limits(ip_addr)"
            )

    # -- key operations

    def create_key(self, key: str, duration_hours: int, created_by: str = None, note: str = None) -> dict:
        now = int(time.time())
        expires = now + (duration_hours * 3600)
        with self._cursor() as cur:
            cur.execute(
                "INSERT INTO license_keys (key, created_at, expires_at, created_by, note) VALUES (?, ?, ?, ?, ?)",
                (key, now, expires, created_by, note)
            )
        return {"key": key, "created_at": now, "expires_at": expires}

    def get_key(self, key: str) -> dict | None:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM license_keys WHERE key = ?", (key,))
            row = cur.fetchone()
            return dict(row) if row else None

    def redeem_key(self, key: str, hwid_hash: str) -> bool:
        now = int(time.time())
        with self._cursor() as cur:
            cur.execute(
                "UPDATE license_keys SET redeemed = 1, redeemed_at = ?, hwid_hash = ? "
                "WHERE key = ? AND redeemed = 0 AND expires_at > ?",
                (now, hwid_hash, key, now)
            )
            return cur.rowcount > 0

    def validate_key(self, key: str, hwid_hash: str) -> dict | None:
        record = self.get_key(key)
        if not record:
            return None
        if record["expires_at"] < int(time.time()):
            return None
        if not record["redeemed"]:
            return None
        if record["hwid_hash"] != hwid_hash:
            return None
        return record

    def revoke_key(self, key: str) -> bool:
        with self._cursor() as cur:
            cur.execute("DELETE FROM license_keys WHERE key = ?", (key,))
            return cur.rowcount > 0

    def list_keys(self, limit: int = 50, offset: int = 0) -> list:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM license_keys ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
            return [dict(r) for r in cur.fetchall()]

    def count_active_keys(self) -> int:
        now = int(time.time())
        with self._cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) as cnt FROM license_keys WHERE expires_at > ? AND redeemed = 1",
                (now,)
            )
            return cur.fetchone()["cnt"]

    # -- logging

    def log_event(self, action: str, status: str, key: str = None,
                  hwid_hash: str = None, ip_addr: str = None, detail: str = None):
        with self._cursor() as cur:
            cur.execute(
                "INSERT INTO auth_logs (key, hwid_hash, ip_addr, action, status, timestamp, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, hwid_hash, ip_addr, action, status, int(time.time()), detail)
            )

    def get_logs(self, limit: int = 100) -> list:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM auth_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
            return [dict(r) for r in cur.fetchall()]

    # -- rate limiting

    def check_rate_limit(self, ip_addr: str, window: int, max_requests: int) -> bool:
        """Returns True if the request should be allowed, False if rate limited."""
        now = int(time.time())
        cutoff = now - window
        with self._cursor() as cur:
            # clean old entries while we're here
            cur.execute("DELETE FROM rate_limits WHERE timestamp < ?", (cutoff,))
            cur.execute(
                "SELECT COUNT(*) as cnt FROM rate_limits WHERE ip_addr = ? AND timestamp >= ?",
                (ip_addr, cutoff)
            )
            count = cur.fetchone()["cnt"]
            if count >= max_requests:
                return False
            cur.execute(
                "INSERT INTO rate_limits (ip_addr, timestamp) VALUES (?, ?)",
                (ip_addr, now)
            )
            return True
