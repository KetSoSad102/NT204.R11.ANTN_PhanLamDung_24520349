from __future__ import annotations

from typing import Any

from ids_alert_report.config import AlertReportConfig, SeverityMapper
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
    ) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self.severity_mapper: SeverityMapper = (
            severity_mapper or self.config.build_severity_mapper()
        )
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

    def _to_raw_dict(self, event: DetectionEvent | dict[str, Any]) -> dict[str, Any]:
        if isinstance(event, DetectionEvent):
            return event.to_dict()
        if isinstance(event, dict):
            return dict(event)
        raise TypeError("Event must be DetectionEvent or dict")

    def process_event(self, event: DetectionEvent | dict[str, Any]) -> AlertProcessResult:
        raw = self._to_raw_dict(event)
        ts = float(raw["timestamp"])
        sid = int(raw["sid"])
        rev = int(raw.get("rev", 1))
        msg = str(raw["msg"]).strip()
        src_ip = str(raw["src_ip"]).strip()
        src_port = int(raw.get("src_port") or 0)
        dst_ip = str(raw["dst_ip"]).strip()
        dst_port = int(raw.get("dst_port") or 0)
        protocol = str(raw["protocol"]).strip().upper()
        raw_prio = raw.get("priority")
        priority = int(raw_prio) if raw_prio is not None and raw_prio != "" else None
        classtype = str(raw["classtype"]).strip() if raw.get("classtype") is not None else None
        app_proto = (
            str(raw["application_protocol"]).strip().upper()
            if raw.get("application_protocol") is not None
            else None
        )
        flow_id = str(raw["flow_id"]).strip() if raw.get("flow_id") is not None else None
        matched_info = str(raw.get("matched_info") or "")

        severity = self.map_priority_to_severity(priority)
        alert_id = self.generate_alert_id()

        alert = Alert(
            alert_id=alert_id,
            timestamp=ts,
            first_seen=ts,
            last_seen=ts,
            count=1,
            sid=sid,
            rev=rev,
            msg=msg,
            severity=severity,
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
        return AlertProcessResult(status="created", alert=alert)

    def format_short_alert(self, alert: Alert) -> str:
        return alert.to_summary_line()
