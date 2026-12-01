from __future__ import annotations

from dataclasses import asdict, dataclass, field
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
            top_n=resolved_top_n,
            time_bucket=resolved_bucket,
        )
