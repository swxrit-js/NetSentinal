"""SQLite storage for events summary and alerts (parameterized queries only).

Schema
------
alerts(id, ts, src_ip, dst_ip, dst_port, protocol, rule, severity,
       explanation, source, created_at)
    source = 'demo' | 'pcap:<name>' so synthetic data is always labeled.
traffic_buckets(id, bucket_ts, source, event_count)
    per-minute counts used for the "traffic over time" chart.
stats(key, value)  -- running totals (events processed, unique sources)
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT,
    dst_port INTEGER,
    protocol TEXT,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    explanation TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule);

CREATE TABLE IF NOT EXISTS traffic_buckets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_ts INTEGER NOT NULL,
    source TEXT NOT NULL,
    event_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_buckets_ts ON traffic_buckets(bucket_ts);

CREATE TABLE IF NOT EXISTS sources_seen (
    src_ip TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS stats (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""


class Database:
    def __init__(self, path=None):
        self.path = Path(path) if path is not None else config.DB_PATH
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._memory_conn = None
        self.init_db()

    @contextmanager
    def _conn(self):
        if str(self.path) == ":memory:":
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row
            conn = self._memory_conn
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            return
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self):
        with self._conn() as c:
            c.executescript(SCHEMA)

    # ---- writes ----
    def add_alerts(self, alerts, source):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = [(a["ts"], a["src_ip"], a.get("dst_ip"), a.get("dst_port"),
                 a.get("protocol"), a["rule"], a["severity"], a["explanation"],
                 source, now) for a in alerts]
        with self._conn() as c:
            c.executemany(
                "INSERT INTO alerts (ts, src_ip, dst_ip, dst_port, protocol, rule, "
                "severity, explanation, source, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                rows)
        return len(rows)

    def add_events_summary(self, events, source):
        """Store per-minute counts and unique sources (no payloads, no per-packet rows)."""
        buckets = {}
        srcs = set()
        for e in events:
            b = int(e["ts"] // 60) * 60
            buckets[b] = buckets.get(b, 0) + 1
            srcs.add(e["src"])
        with self._conn() as c:
            c.executemany(
                "INSERT INTO traffic_buckets (bucket_ts, source, event_count) VALUES (?,?,?)",
                [(b, source, n) for b, n in sorted(buckets.items())])
            c.executemany("INSERT OR IGNORE INTO sources_seen (src_ip) VALUES (?)",
                          [(s,) for s in srcs])
            c.execute(
                "INSERT INTO stats (key, value) VALUES ('events_processed', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
                (len(events),))

    def clear_all(self):
        with self._conn() as c:
            for t in ("alerts", "traffic_buckets", "sources_seen", "stats"):
                c.execute(f"DELETE FROM {t}")  # fixed table names, no user input

    # ---- reads ----
    @staticmethod
    def _filters(severity=None, rule=None, src_ip=None):
        where, params = [], []
        if severity:
            where.append("severity = ?"); params.append(severity)
        if rule:
            where.append("rule = ?"); params.append(rule)
        if src_ip:
            where.append("src_ip LIKE ?"); params.append(f"%{src_ip}%")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        return clause, params

    def get_alerts(self, severity=None, rule=None, src_ip=None, limit=200):
        limit = max(1, min(int(limit), config.MAX_ALERT_ROWS))
        clause, params = self._filters(severity, rule, src_ip)
        with self._conn() as c:
            rows = c.execute(
                f"SELECT * FROM alerts{clause} ORDER BY ts DESC, id DESC LIMIT ?",
                params + [limit]).fetchall()
        return [dict(r) for r in rows]

    def summary(self):
        with self._conn() as c:
            total_alerts = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            high = c.execute("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'").fetchone()[0]
            unique_src = c.execute("SELECT COUNT(*) FROM sources_seen").fetchone()[0]
            row = c.execute("SELECT value FROM stats WHERE key='events_processed'").fetchone()
            events = row[0] if row else 0
            sev_rows = c.execute(
                "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity").fetchall()
            bucket_rows = c.execute(
                "SELECT bucket_ts, SUM(event_count) AS n FROM traffic_buckets "
                "GROUP BY bucket_ts ORDER BY bucket_ts").fetchall()
        by_sev = {s: 0 for s in config.SEVERITIES}
        for r in sev_rows:
            by_sev[r["severity"]] = r["n"]
        return {
            "events_processed": events,
            "total_alerts": total_alerts,
            "high_alerts": high,
            "unique_sources": unique_src,
            "by_severity": by_sev,
            "traffic": [{"bucket_ts": r["bucket_ts"], "count": r["n"]} for r in bucket_rows],
        }
