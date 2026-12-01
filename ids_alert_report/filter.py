from __future__ import annotations

from dataclasses import dataclass

from ids_alert_report.config import AlertReportConfig, SeverityMapper
from ids_alert_report.models import Alert


@dataclass
class FilterDecision:
    allowed: bool
    action: str = "allow"
    reason: str | None = None


class AlertFilter:
    def __init__(
        self,
        config: AlertReportConfig | None = None,
        severity_mapper: SeverityMapper | None = None,
    ) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self.severity_mapper: SeverityMapper = (
            severity_mapper or self.config.build_severity_mapper()
        )
        self.filtered_count: int = 0
        self.suppressed_count: int = 0
        self.passed_count: int = 0

    def evaluate(self, alert: Alert) -> FilterDecision:
        min_sev = str(self.config.minimum_severity or "LOW").strip().upper()
        min_rank = self.severity_mapper.get_rank(min_sev)
        alert_rank = self.severity_mapper.get_rank(alert.severity)

        if min_rank > 0 and alert_rank < min_rank:
            self.filtered_count += 1
            return FilterDecision(
                allowed=False,
                action="filtered",
                reason=f"severity {alert.severity} below minimum_severity {min_sev}",
            )

        self.passed_count += 1
        return FilterDecision(allowed=True, action="allow", reason=None)

    def filter_alerts(self, alerts: list[Alert]) -> list[Alert]:
        kept: list[Alert] = []
        for alert in alerts:
            if self.evaluate(alert).allowed:
                kept.append(alert)
        return kept
