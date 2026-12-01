from __future__ import annotations

import ipaddress
import math
from typing import Any

from ids_alert_report.aggregator import AlertAggregator
from ids_alert_report.config import AlertReportConfig, SeverityMapper
from ids_alert_report.filter import AlertFilter
from ids_alert_report.models import Alert, AlertProcessResult
from ids_rule_engine.models import DetectionEvent


class AlertManager:
    MANDATORY_FIELDS: tuple[str, ...] = (
        "timestamp",
        "sid",
        "msg",
        "src_ip",
        "dst_ip",
        "protocol",
    )

    def __init__(
        self,
        config: AlertReportConfig | None = None,
        id_prefix: str = "A",
        start_seq: int = 1,
        severity_mapper: SeverityMapper | None = None,
        alert_filter: AlertFilter | None = None,
        aggregator: AlertAggregator | None = None,
    ) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self.severity_mapper: SeverityMapper = (
            severity_mapper or self.config.build_severity_mapper()
        )
        self.alert_filter: AlertFilter = alert_filter or AlertFilter(
            config=self.config,
            severity_mapper=self.severity_mapper,
        )
        self.aggregator: AlertAggregator = aggregator or AlertAggregator(config=self.config)
        self.id_prefix: str = id_prefix
        self._seq: int = start_seq - 1
        self._generated_ids: set[str] = set()

    def generate_alert_id(self) -> str:
        while True:
            self._seq += 1
            candidate = f"{self.id_prefix}{self._seq:06d}"
            if candidate not in self._generated_ids:
                self._generated_ids.add(candidate)
                return candidate

    def map_priority_to_severity(self, priority: int | str | None) -> str:
        return self.severity_mapper.map_priority(priority)

    def _to_raw_dict(self, event: Any) -> dict[str, Any]:
        if isinstance(event, DetectionEvent):
            return event.to_dict()
        if isinstance(event, dict):
            return dict(event)
        raise TypeError("Event must be DetectionEvent or dict")

    def _parse_float(self, val: Any, field_name: str, errors: list[str]) -> float | None:
        if val is None or isinstance(val, bool) or val == "":
            errors.append(f"missing mandatory field: {field_name}")
            return None
        try:
            num = float(val)
        except (TypeError, ValueError):
            errors.append(f"invalid numeric value for {field_name}: {val!r}")
            return None
        if not math.isfinite(num) or num < 0:
            errors.append(f"out of range {field_name}: {val!r}")
            return None
        return num

    def _parse_positive_int(self, val: Any, field_name: str, errors: list[str]) -> int | None:
        if val is None or isinstance(val, bool) or val == "":
            errors.append(f"missing mandatory field: {field_name}")
            return None
        if isinstance(val, float):
            errors.append(f"invalid integer for {field_name}: {val!r}")
            return None
        try:
            num = int(val)
        except (TypeError, ValueError):
            errors.append(f"invalid integer for {field_name}: {val!r}")
            return None
        if num <= 0:
            errors.append(f"must be positive integer for {field_name}: {val!r}")
            return None
        return num

    def _parse_port(self, val: Any, field_name: str, errors: list[str]) -> int:
        if val is None or val == "":
            return 0
        if isinstance(val, bool) or isinstance(val, float):
            errors.append(f"invalid port for {field_name}: {val!r}")
            return 0
        try:
            port = int(val)
        except (TypeError, ValueError):
            errors.append(f"invalid port for {field_name}: {val!r}")
            return 0
        if port < 0 or port > 65535:
            errors.append(f"port out of range for {field_name}: {val!r}")
            return 0
        return port

    def _parse_ip(self, val: Any, field_name: str, errors: list[str]) -> str | None:
        if val is None or str(val).strip() == "":
            errors.append(f"missing mandatory field: {field_name}")
            return None
        ip_str = str(val).strip()
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            errors.append(f"invalid IP address for {field_name}: {val!r}")
            return None
        return ip_str

    def _parse_non_empty_str(self, val: Any, field_name: str, errors: list[str]) -> str | None:
        if val is None or str(val).strip() == "":
            errors.append(f"missing mandatory field: {field_name}")
            return None
        return str(val).strip()

    def process_event(self, event: DetectionEvent | dict[str, Any] | Any) -> AlertProcessResult:
        try:
            raw = self._to_raw_dict(event)
        except TypeError as exc:
            return AlertProcessResult(
                status="rejected",
                alert=None,
                reason=str(exc),
                errors=[str(exc)],
            )

        errors: list[str] = []
        ts = self._parse_float(raw.get("timestamp"), "timestamp", errors)
        sid = self._parse_positive_int(raw.get("sid"), "sid", errors)
        msg = self._parse_non_empty_str(raw.get("msg"), "msg", errors)
        src_ip = self._parse_ip(raw.get("src_ip"), "src_ip", errors)
        dst_ip = self._parse_ip(raw.get("dst_ip"), "dst_ip", errors)
        protocol_raw = self._parse_non_empty_str(raw.get("protocol"), "protocol", errors)
        protocol = protocol_raw.upper() if protocol_raw is not None else None

        src_port = self._parse_port(raw.get("src_port"), "src_port", errors)
        dst_port = self._parse_port(raw.get("dst_port"), "dst_port", errors)

        raw_rev = raw.get("rev", 1)
        if raw_rev is None or raw_rev == "":
            rev = 1
        elif isinstance(raw_rev, bool):
            errors.append(f"invalid rev: {raw_rev!r}")
            rev = 1
        else:
            try:
                rev = int(raw_rev)
            except (TypeError, ValueError):
                errors.append(f"invalid rev: {raw_rev!r}")
                rev = 1

        raw_prio = raw.get("priority")
        if raw_prio is None or raw_prio == "":
            priority = None
        elif isinstance(raw_prio, bool):
            errors.append(f"invalid priority: {raw_prio!r}")
            priority = None
        else:
            try:
                priority = int(raw_prio)
            except (TypeError, ValueError):
                errors.append(f"invalid priority: {raw_prio!r}")
                priority = None

        if errors:
            if self.config.strict_validation or ts is None or sid is None:
                return AlertProcessResult(
                    status="rejected",
                    alert=None,
                    reason="; ".join(errors),
                    errors=errors,
                )

            alert = Alert(
                alert_id=self.generate_alert_id(),
                timestamp=ts,
                first_seen=ts,
                last_seen=ts,
                count=1,
                sid=sid,
                rev=rev,
                msg=msg or "UNKNOWN_MESSAGE",
                severity=self.map_priority_to_severity(priority),
                src_ip=src_ip or "0.0.0.0",
                src_port=src_port,
                dst_ip=dst_ip or "0.0.0.0",
                dst_port=dst_port,
                protocol=protocol or "UNKNOWN",
                priority=priority,
                classtype=(
                    str(raw["classtype"]).strip() if raw.get("classtype") is not None else None
                ),
                application_protocol=(
                    str(raw["application_protocol"]).strip().upper()
                    if raw.get("application_protocol") is not None
                    else None
                ),
                flow_id=str(raw["flow_id"]).strip() if raw.get("flow_id") is not None else None,
                matched_info=str(raw.get("matched_info") or ""),
                status="partial",
            )
            decision = self.alert_filter.evaluate(alert)
            if not decision.allowed:
                return AlertProcessResult(
                    status=decision.action,
                    alert=None,
                    reason=decision.reason,
                    errors=errors,
                )
            agg_status, final_alert = self.aggregator.process(alert)
            res_status = agg_status if agg_status == "aggregated" else "partial"
            return AlertProcessResult(
                status=res_status,
                alert=final_alert,
                reason="; ".join(errors),
                errors=errors,
            )

        classtype = str(raw["classtype"]).strip() if raw.get("classtype") is not None else None
        app_proto = (
            str(raw["application_protocol"]).strip().upper()
            if raw.get("application_protocol") is not None
            else None
        )
        flow_id = str(raw["flow_id"]).strip() if raw.get("flow_id") is not None else None
        matched_info = str(raw.get("matched_info") or "")

        alert = Alert(
            alert_id=self.generate_alert_id(),
            timestamp=ts,
            first_seen=ts,
            last_seen=ts,
            count=1,
            sid=sid,
            rev=rev,
            msg=msg,
            severity=self.map_priority_to_severity(priority),
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            priority=priority,
            classtype=classtype,
            application_protocol=app_proto,
            flow_id=flow_id,
            matched_info=matched_info,
            status="active",
        )
        decision = self.alert_filter.evaluate(alert)
        if not decision.allowed:
            return AlertProcessResult(
                status=decision.action,
                alert=None,
                reason=decision.reason,
            )
        agg_status, final_alert = self.aggregator.process(alert)
        return AlertProcessResult(status=agg_status, alert=final_alert)

    def get_alerts(self) -> list[Alert]:
        return self.aggregator.get_alerts()

    def format_short_alert(self, alert: Alert) -> str:
        return alert.to_summary_line()
