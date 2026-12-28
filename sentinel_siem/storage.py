"""SQLite persistence layer for Sentinel Log SIEM (parameterized SQL only)."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from .models import SEVERITY_RANK, VALID_STATUSES, Alert, LogEvent, utc_now_iso


class SIEMStorage:
    """Thread-safe SQLite store for parsed log events and generated alerts."""

    def __init__(self, db_path: str = "sentinel.db") -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_ip TEXT NOT NULL DEFAULT '',
                    dest_ip TEXT NOT NULL DEFAULT '',
                    dest_port INTEGER,
                    protocol TEXT NOT NULL DEFAULT '',
                    username TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL DEFAULT '',
                    path TEXT NOT NULL DEFAULT '',
                    status_code INTEGER,
                    user_agent TEXT NOT NULL DEFAULT '',
                    message TEXT NOT NULL DEFAULT '',
                    raw_line TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(source_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_alerts_mitre ON alerts(mitre_id);
                """
            )
            self._conn.commit()

    def insert_events(self, events: list[LogEvent]) -> int:
        if not events:
            return 0
        rows = [
            (
                e.timestamp, e.source, e.event_type, e.source_ip, e.dest_ip,
                e.dest_port, e.protocol, e.username, e.action, e.method,
                e.path, e.status_code, e.user_agent, e.message, e.raw_line,
            )
            for e in events
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO events (
                    timestamp, source, event_type, source_ip, dest_ip,
                    dest_port, protocol, username, action, method,
                    path, status_code, user_agent, message, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def insert_alerts(self, alerts: list[Alert]) -> int:
        """Insert alerts deduplicated by fingerprint; returns count of newly created rows."""
        if not alerts:
            return 0
        created = 0
        with self._lock:
            for a in alerts:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        fingerprint, rule_id, title, severity, mitre_id, mitre_tactic,
                        description, source_ip, event_count, first_seen, last_seen,
                        evidence_json, status, notes, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        a.fingerprint, a.rule_id, a.title, a.severity, a.mitre_id,
                        a.mitre_tactic, a.description, a.source_ip, a.event_count,
                        a.first_seen, a.last_seen, json.dumps(a.evidence),
                        a.status if a.status in VALID_STATUSES else "open",
                        a.notes, a.created_at or utc_now_iso(),
                    ),
                )
                if cur.rowcount > 0:
                    created += 1
                    a.id = cur.lastrowid
                else:
                    # Update event count and last_seen if existing alert saw more events
                    self._conn.execute(
                        """
                        UPDATE alerts
                        SET event_count = MAX(event_count, ?),
                            last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END
                        WHERE fingerprint = ?
                        """,
                        (a.event_count, a.last_seen, a.last_seen, a.fingerprint),
                    )
            self._conn.commit()
        return created

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        return Alert(
            id=row["id"],
            fingerprint=row["fingerprint"],
            rule_id=row["rule_id"],
            title=row["title"],
            severity=row["severity"],
            mitre_id=row["mitre_id"],
            mitre_tactic=row["mitre_tactic"],
            description=row["description"],
            source_ip=row["source_ip"],
            event_count=row["event_count"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            evidence=json.loads(row["evidence_json"]),
            status=row["status"],
            notes=row["notes"],
            created_at=row["created_at"],
        )

    def list_alerts(
        self,
        severity: str | None = None,
        status: str | None = None,
        mitre_id: str | None = None,
        query: str | None = None,
    ) -> list[Alert]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if status:
            clauses.append("LOWER(status) = ?")
            params.append(status.lower())
        if mitre_id:
            clauses.append("UPPER(mitre_id) = ?")
            params.append(mitre_id.upper())
        if query:
            like = f"%{query}%"
            clauses.append("(title LIKE ? OR description LIKE ? OR source_ip LIKE ? OR rule_id LIKE ?)")
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        alerts = [self._row_to_alert(r) for r in rows]
        alerts.sort(key=lambda a: (SEVERITY_RANK.get(a.severity, 0), a.last_seen), reverse=True)
        return alerts

    def update_alert(self, alert_id: int, status: str | None = None, notes: str | None = None) -> Alert | None:
        if status is not None and status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Must be one of: {', '.join(VALID_STATUSES)}")

        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            new_status = status if status is not None else row["status"]
            new_notes = notes if notes is not None else row["notes"]
            self._conn.execute(
                "UPDATE alerts SET status = ?, notes = ? WHERE id = ?",
                (new_status, new_notes, alert_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(updated)

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            total_events = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            open_alerts = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status IN ('open', 'investigating')"
            ).fetchone()[0]

            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
            by_severity = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            for r in sev_rows:
                by_severity[r["severity"]] = r["cnt"]

            mitre_rows = self._conn.execute(
                """
                SELECT mitre_id, mitre_tactic, COUNT(*) AS cnt
                FROM alerts
                GROUP BY mitre_id, mitre_tactic
                ORDER BY cnt DESC, mitre_id ASC
                """
            ).fetchall()
            by_mitre = [
                {"mitre_id": r["mitre_id"], "mitre_tactic": r["mitre_tactic"], "count": r["cnt"]}
                for r in mitre_rows
            ]

            ip_rows = self._conn.execute(
                """
                SELECT source_ip, COUNT(*) AS alert_count, SUM(event_count) AS event_total
                FROM alerts
                WHERE source_ip != ''
                GROUP BY source_ip
                ORDER BY alert_count DESC, event_total DESC
                LIMIT 10
                """
            ).fetchall()
            top_ips = [
                {
                    "source_ip": r["source_ip"],
                    "alert_count": r["alert_count"],
                    "event_total": r["event_total"],
                }
                for r in ip_rows
            ]

            src_rows = self._conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM events GROUP BY source ORDER BY cnt DESC"
            ).fetchall()
            events_by_source = {r["source"]: r["cnt"] for r in src_rows}

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "by_severity": by_severity,
            "by_mitre": by_mitre,
            "top_source_ips": top_ips,
            "events_by_source": events_by_source,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
