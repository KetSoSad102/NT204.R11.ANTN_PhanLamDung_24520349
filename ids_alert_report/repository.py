from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.models import Alert


class AlertRepository:
    SUPPORTED_TYPES: tuple[str, ...] = ("jsonl", "sqlite")

    def __init__(
        self,
        config: AlertReportConfig | None = None,
        storage_type: str | None = None,
        storage_path: str | Path | None = None,
    ) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self.storage_type: str = (storage_type or self.config.storage_type).strip().lower()
        if self.storage_type not in self.SUPPORTED_TYPES:
            raise ValueError(f"Unsupported storage_type: {self.storage_type}")
        self.storage_path: Path = Path(storage_path or self.config.storage_path)
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        if self.storage_type == "sqlite":
            self._init_sqlite()

    def _connect_sqlite(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.storage_path))

    def _init_sqlite(self) -> None:
        with self._connect_sqlite() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    count INTEGER NOT NULL,
                    sid INTEGER NOT NULL,
                    rev INTEGER NOT NULL,
                    msg TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    priority INTEGER,
                    classtype TEXT,
                    application_protocol TEXT,
                    flow_id TEXT,
                    matched_info TEXT NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _upsert_sqlite(self, conn: sqlite3.Connection, alert: Alert) -> None:
        conn.execute(
            """
            INSERT INTO alerts (
                alert_id, timestamp, first_seen, last_seen, count,
                sid, rev, msg, severity, src_ip, src_port, dst_ip, dst_port,
                protocol, priority, classtype, application_protocol,
                flow_id, matched_info, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET
                timestamp=excluded.timestamp,
                first_seen=excluded.first_seen,
                last_seen=excluded.last_seen,
                count=excluded.count,
                sid=excluded.sid,
                rev=excluded.rev,
                msg=excluded.msg,
                severity=excluded.severity,
                src_ip=excluded.src_ip,
                src_port=excluded.src_port,
                dst_ip=excluded.dst_ip,
                dst_port=excluded.dst_port,
                protocol=excluded.protocol,
                priority=excluded.priority,
                classtype=excluded.classtype,
                application_protocol=excluded.application_protocol,
                flow_id=excluded.flow_id,
                matched_info=excluded.matched_info,
                status=excluded.status
            """,
            (
                alert.alert_id,
                alert.timestamp,
                alert.first_seen,
                alert.last_seen,
                alert.count,
                alert.sid,
                alert.rev,
                alert.msg,
                alert.severity,
                alert.src_ip,
                alert.src_port,
                alert.dst_ip,
                alert.dst_port,
                alert.protocol,
                alert.priority,
                alert.classtype,
                alert.application_protocol,
                alert.flow_id,
                alert.matched_info,
                alert.status,
            ),
        )

    def save(self, alert: Alert) -> None:
        if self.storage_type == "sqlite":
            with self._connect_sqlite() as conn:
                self._upsert_sqlite(conn, alert)
                conn.commit()
            return

        existing = self.load_all()
        updated = False
        for idx, item in enumerate(existing):
            if item.alert_id == alert.alert_id:
                existing[idx] = alert
                updated = True
                break
        if not updated:
            existing.append(alert)
        self._write_jsonl(existing)

    def save_all(self, alerts: list[Alert], overwrite: bool = False) -> None:
        if self.storage_type == "sqlite":
            with self._connect_sqlite() as conn:
                if overwrite:
                    conn.execute("DELETE FROM alerts")
                for alert in alerts:
                    self._upsert_sqlite(conn, alert)
                conn.commit()
            return

        if overwrite:
            self._write_jsonl(alerts)
            return

        existing = self.load_all()
        index_by_id = {a.alert_id: i for i, a in enumerate(existing)}
        for alert in alerts:
            if alert.alert_id in index_by_id:
                existing[index_by_id[alert.alert_id]] = alert
            else:
                index_by_id[alert.alert_id] = len(existing)
                existing.append(alert)
        self._write_jsonl(existing)

    def _write_jsonl(self, alerts: list[Alert]) -> None:
        with self.storage_path.open("w", encoding="utf-8") as fp:
            for alert in alerts:
                fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    def load_all(self) -> list[Alert]:
        if self.storage_type == "sqlite":
            if not self.storage_path.exists():
                return []
            with self._connect_sqlite() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY first_seen ASC, alert_id ASC"
                ).fetchall()
            return [Alert.from_dict(dict(row)) for row in rows]

        if not self.storage_path.exists():
            return []
        alerts: list[Alert] = []
        with self.storage_path.open("r", encoding="utf-8") as fp:
            for line in fp:
                stripped = line.strip()
                if not stripped:
                    continue
                alerts.append(Alert.from_dict(json.loads(stripped)))
        return alerts

    def clear(self) -> None:
        if self.storage_type == "sqlite":
            with self._connect_sqlite() as conn:
                conn.execute("DELETE FROM alerts")
                conn.commit()
            return
        if self.storage_path.exists():
            self.storage_path.unlink()

    def export_short_alerts(
        self,
        alerts: list[Alert] | None = None,
        output_path: str | Path | None = None,
    ) -> list[str]:
        target = alerts if alerts is not None else self.load_all()
        lines = [alert.to_summary_line() for alert in target]
        if output_path is not None:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("w", encoding="utf-8") as fp:
                for line in lines:
                    fp.write(line + "\n")
        return lines
