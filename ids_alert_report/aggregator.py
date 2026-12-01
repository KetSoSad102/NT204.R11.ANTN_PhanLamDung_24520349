from __future__ import annotations

from typing import Any

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.models import Alert


class AlertAggregator:
    def __init__(self, config: AlertReportConfig | None = None) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self._active_groups: dict[tuple[Any, ...], Alert] = {}
        self._alerts: list[Alert] = []
        self.aggregated_events_count: int = 0
        self.unique_alerts_count: int = 0
        self.window_rollovers_count: int = 0

    def build_key(self, alert: Alert) -> tuple[Any, ...]:
        return tuple(getattr(alert, field_name, None) for field_name in self.config.aggregation_key_fields)

    def get_alerts(self) -> list[Alert]:
        return list(self._alerts)

    def get_total_event_count(self) -> int:
        return sum(a.count for a in self._alerts)

    def flush_expired(self, current_time: float) -> int:
        window = max(0.0, float(self.config.aggregation_window))
        expired_keys = [
            key
            for key, active in self._active_groups.items()
            if (current_time - active.first_seen) > window
        ]
        for key in expired_keys:
            del self._active_groups[key]
        return len(expired_keys)

    def clear(self) -> None:
        self._active_groups.clear()
        self._alerts.clear()
        self.aggregated_events_count = 0
        self.unique_alerts_count = 0
        self.window_rollovers_count = 0

    def process(self, alert: Alert) -> tuple[str, Alert]:
        if not self.config.aggregation_enabled:
            self._alerts.append(alert)
            self.unique_alerts_count += 1
            return ("created", alert)

        key = self.build_key(alert)
        existing = self._active_groups.get(key)
        if existing is not None:
            window = max(0.0, float(self.config.aggregation_window))
            if (alert.timestamp - existing.first_seen) <= window and alert.timestamp >= existing.first_seen:
                existing.count += 1
                if alert.timestamp > existing.last_seen:
                    existing.last_seen = alert.timestamp
                self.aggregated_events_count += 1
                return ("aggregated", existing)
            self.window_rollovers_count += 1

        self._active_groups[key] = alert
        self._alerts.append(alert)
        self.unique_alerts_count += 1
        return ("created", alert)
