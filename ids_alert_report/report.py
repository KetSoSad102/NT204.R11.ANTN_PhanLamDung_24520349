from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.models import Alert
from ids_alert_report.repository import AlertRepository


@dataclass
class SecurityReport:
    period_start: float | None
    period_end: float | None
    total_alerts: int = 0
    total_count: int = 0
    severity_distribution: dict[str, int] = field(default_factory=dict)
    severity_event_counts: dict[str, int] = field(default_factory=dict)
    top_sids: list[dict[str, Any]] = field(default_factory=list)
    top_classtypes: list[dict[str, Any]] = field(default_factory=list)
    top_src_ips: list[dict[str, Any]] = field(default_factory=list)
    top_dst_ips: list[dict[str, Any]] = field(default_factory=list)
    protocol_stats: dict[str, int] = field(default_factory=dict)
    application_protocol_stats: dict[str, int] = field(default_factory=dict)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    top_n: int = 5
    time_bucket: str = "hour"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ReportGenerator:
    DEFAULT_SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    def __init__(
        self,
        repository: AlertRepository,
        config: AlertReportConfig | None = None,
    ) -> None:
        self.repository: AlertRepository = repository
        self.config: AlertReportConfig = config or AlertReportConfig()

    def _compute_severity_stats(
        self, alerts: list[Alert]
    ) -> tuple[dict[str, int], dict[str, int]]:
        dist: dict[str, int] = {sev: 0 for sev in self.DEFAULT_SEVERITIES}
        event_counts: dict[str, int] = {sev: 0 for sev in self.DEFAULT_SEVERITIES}
        for alert in alerts:
            sev = alert.severity.strip().upper()
            dist[sev] = dist.get(sev, 0) + 1
            event_counts[sev] = event_counts.get(sev, 0) + alert.count
        return dist, event_counts

    def _compute_top_sids(self, alerts: list[Alert], top_n: int) -> list[dict[str, Any]]:
        if top_n <= 0:
            return []
        buckets: dict[int, dict[str, Any]] = {}
        for alert in alerts:
            entry = buckets.get(alert.sid)
            if entry is None:
                buckets[alert.sid] = {
                    "sid": alert.sid,
                    "msg": alert.msg,
                    "classtype": alert.classtype or "unknown",
                    "alert_count": 1,
                    "event_count": alert.count,
                }
            else:
                entry["alert_count"] += 1
                entry["event_count"] += alert.count
        ranked = sorted(
            buckets.values(),
            key=lambda x: (-x["event_count"], -x["alert_count"], x["sid"]),
        )
        return ranked[:top_n]

    def _compute_top_classtypes(
        self, alerts: list[Alert], top_n: int
    ) -> list[dict[str, Any]]:
        if top_n <= 0:
            return []
        buckets: dict[str, dict[str, Any]] = {}
        for alert in alerts:
            label = alert.classtype or "unknown"
            entry = buckets.get(label)
            if entry is None:
                buckets[label] = {
                    "classtype": label,
                    "alert_count": 1,
                    "event_count": alert.count,
                }
            else:
                entry["alert_count"] += 1
                entry["event_count"] += alert.count
        ranked = sorted(
            buckets.values(),
            key=lambda x: (-x["event_count"], -x["alert_count"], x["classtype"]),
        )
        return ranked[:top_n]

    def _compute_top_ips(
        self, alerts: list[Alert], field_name: str, top_n: int
    ) -> list[dict[str, Any]]:
        if top_n <= 0:
            return []
        buckets: dict[str, dict[str, Any]] = {}
        for alert in alerts:
            ip_val = str(getattr(alert, field_name))
            entry = buckets.get(ip_val)
            if entry is None:
                buckets[ip_val] = {
                    "ip": ip_val,
                    "alert_count": 1,
                    "event_count": alert.count,
                }
            else:
                entry["alert_count"] += 1
                entry["event_count"] += alert.count
        ranked = sorted(
            buckets.values(),
            key=lambda x: (-x["event_count"], -x["alert_count"], x["ip"]),
        )
        return ranked[:top_n]

    def _compute_protocol_stats(
        self, alerts: list[Alert]
    ) -> tuple[dict[str, int], dict[str, int]]:
        transport_stats: dict[str, int] = {}
        app_stats: dict[str, int] = {}
        for alert in alerts:
            proto = (alert.protocol or "UNKNOWN").strip().upper()
            transport_stats[proto] = transport_stats.get(proto, 0) + 1
            app_proto = (alert.application_protocol or "UNKNOWN").strip().upper()
            app_stats[app_proto] = app_stats.get(app_proto, 0) + 1
        sorted_transport = dict(sorted(transport_stats.items(), key=lambda kv: (-kv[1], kv[0])))
        sorted_app = dict(sorted(app_stats.items(), key=lambda kv: (-kv[1], kv[0])))
        return sorted_transport, sorted_app

    def _format_bucket(self, timestamp: float, time_bucket: str) -> str:
        dt = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
        if time_bucket == "minute":
            return dt.strftime("%Y-%m-%d %H:%M")
        return dt.strftime("%Y-%m-%d %H:00")

    def _compute_timeline(
        self, alerts: list[Alert], time_bucket: str
    ) -> list[dict[str, Any]]:
        if time_bucket not in ("hour", "minute"):
            raise ValueError(f"Unsupported time_bucket: {time_bucket}")
        buckets: dict[str, dict[str, Any]] = {}
        for alert in alerts:
            label = self._format_bucket(alert.first_seen, time_bucket)
            entry = buckets.get(label)
            if entry is None:
                buckets[label] = {
                    "bucket": label,
                    "alert_count": 1,
                    "event_count": alert.count,
                }
            else:
                entry["alert_count"] += 1
                entry["event_count"] += alert.count
        return [buckets[k] for k in sorted(buckets.keys())]

    def generate(
        self,
        from_time: float | None = None,
        to_time: float | None = None,
        top_n: int | None = None,
        time_bucket: str | None = None,
    ) -> SecurityReport:
        resolved_top_n = top_n if top_n is not None else self.config.report_top_n
        resolved_bucket = (
            time_bucket.strip().lower()
            if time_bucket is not None
            else self.config.time_bucket
        )
        alerts = self.repository.query(from_time=from_time, to_time=to_time)
        sev_dist, sev_events = self._compute_severity_stats(alerts)
        proto_stats, app_proto_stats = self._compute_protocol_stats(alerts)
        timeline = self._compute_timeline(alerts, resolved_bucket)

        return SecurityReport(
            period_start=from_time,
            period_end=to_time,
            total_alerts=len(alerts),
            total_count=sum(a.count for a in alerts),
            severity_distribution=sev_dist,
            severity_event_counts=sev_events,
            top_sids=self._compute_top_sids(alerts, resolved_top_n),
            top_classtypes=self._compute_top_classtypes(alerts, resolved_top_n),
            top_src_ips=self._compute_top_ips(alerts, "src_ip", resolved_top_n),
            top_dst_ips=self._compute_top_ips(alerts, "dst_ip", resolved_top_n),
            protocol_stats=proto_stats,
            application_protocol_stats=app_proto_stats,
            timeline=timeline,
            top_n=resolved_top_n,
            time_bucket=resolved_bucket,
        )

    def _format_timestamp_label(self, ts: float | None, bound_name: str) -> str:
        if ts is None:
            return bound_name
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M")

    def render_text(self, report: SecurityReport) -> str:
        start_str = self._format_timestamp_label(report.period_start, "START")
        end_str = self._format_timestamp_label(report.period_end, "END")
        crit = report.severity_distribution.get("CRITICAL", 0)
        high = report.severity_distribution.get("HIGH", 0)
        med = report.severity_distribution.get("MEDIUM", 0)
        low = report.severity_distribution.get("LOW", 0)

        top_sid_str = (
            f"{report.top_sids[0]['sid']} ({report.top_sids[0]['event_count']})"
            if report.top_sids
            else "N/A"
        )
        top_src_str = (
            f"{report.top_src_ips[0]['ip']} ({report.top_src_ips[0]['event_count']})"
            if report.top_src_ips
            else "N/A"
        )

        lines: list[str] = [
            "IDS SECURITY REPORT",
            f"Period: {start_str} -> {end_str}",
            (
                f"Total alerts: {report.total_alerts} | Total events: {report.total_count} | "
                f"Critical: {crit} | High: {high} | Medium: {med} | Low: {low}"
            ),
            f"Top SID: {top_sid_str} | Top source: {top_src_str}",
            "",
            f"Top-{report.top_n} SIDs:",
        ]
        if report.top_sids:
            for item in report.top_sids:
                lines.append(
                    f"  - SID {item['sid']}: alerts={item['alert_count']}, "
                    f"events={item['event_count']}, classtype={item['classtype']}, msg={item['msg']}"
                )
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append(f"Top-{report.top_n} Classtypes:")
        if report.top_classtypes:
            for item in report.top_classtypes:
                lines.append(
                    f"  - {item['classtype']}: alerts={item['alert_count']}, events={item['event_count']}"
                )
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append(f"Top-{report.top_n} Source IPs:")
        if report.top_src_ips:
            for item in report.top_src_ips:
                lines.append(
                    f"  - {item['ip']}: alerts={item['alert_count']}, events={item['event_count']}"
                )
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append(f"Top-{report.top_n} Destination IPs:")
        if report.top_dst_ips:
            for item in report.top_dst_ips:
                lines.append(
                    f"  - {item['ip']}: alerts={item['alert_count']}, events={item['event_count']}"
                )
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append("Transport Protocols:")
        if report.protocol_stats:
            for proto, cnt in report.protocol_stats.items():
                lines.append(f"  - {proto}: {cnt}")
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append("Application Protocols:")
        if report.application_protocol_stats:
            for proto, cnt in report.application_protocol_stats.items():
                lines.append(f"  - {proto}: {cnt}")
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append(f"Timeline ({report.time_bucket}):")
        if report.timeline:
            for bucket in report.timeline:
                lines.append(
                    f"  - {bucket['bucket']}: alerts={bucket['alert_count']}, events={bucket['event_count']}"
                )
        else:
            lines.append("  (none)")

        return "\n".join(lines) + "\n"

    def render_json(self, report: SecurityReport, indent: int = 2) -> str:
        return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent) + "\n"

    def export_text(self, report: SecurityReport, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render_text(report), encoding="utf-8")
        return path

    def export_json(
        self,
        report: SecurityReport,
        output_path: str | Path,
        indent: int = 2,
    ) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render_json(report, indent=indent), encoding="utf-8")
        return path
