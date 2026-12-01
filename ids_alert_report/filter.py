from __future__ import annotations

import ipaddress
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

    def _ip_matches_list(self, ip_str: str, patterns: list[str]) -> bool:
        if not patterns:
            return False
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return ip_str.strip() in patterns

        for pat in patterns:
            pat_clean = pat.strip()
            if not pat_clean:
                continue
            try:
                if "/" in pat_clean:
                    if addr in ipaddress.ip_network(pat_clean, strict=False):
                        return True
                elif addr == ipaddress.ip_address(pat_clean):
                    return True
            except ValueError:
                if ip_str.strip() == pat_clean:
                    return True
        return False

    def evaluate(self, alert: Alert) -> FilterDecision:
        if alert.sid in set(self.config.suppressed_sids):
            self.suppressed_count += 1
            return FilterDecision(
                allowed=False,
                action="suppressed",
                reason=f"sid {alert.sid} is suppressed",
            )

        if self._ip_matches_list(alert.src_ip, self.config.blocked_src_ips):
            self.filtered_count += 1
            return FilterDecision(
                allowed=False,
                action="filtered",
                reason=f"src_ip {alert.src_ip} is filtered",
            )

        if self._ip_matches_list(alert.dst_ip, self.config.blocked_dst_ips):
            self.filtered_count += 1
            return FilterDecision(
                allowed=False,
                action="filtered",
                reason=f"dst_ip {alert.dst_ip} is filtered",
            )

        allowed_protos = {p.strip().upper() for p in self.config.allowed_protocols if p.strip()}
        if allowed_protos and alert.protocol.strip().upper() not in allowed_protos:
            self.filtered_count += 1
            return FilterDecision(
                allowed=False,
                action="filtered",
                reason=f"protocol {alert.protocol} not in allowed_protocols",
            )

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
