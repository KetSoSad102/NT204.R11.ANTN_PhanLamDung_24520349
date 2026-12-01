from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Alert:
    alert_id: str
    timestamp: float
    first_seen: float
    last_seen: float
    count: int
    sid: int
    rev: int
    msg: str
    severity: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    priority: int | None = None
    classtype: str | None = None
    application_protocol: str | None = None
    flow_id: str | None = None
    matched_info: str = ""
    status: str = "active"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Alert:
        ts = float(data["timestamp"])
        return cls(
            alert_id=str(data["alert_id"]),
            timestamp=ts,
            first_seen=float(data.get("first_seen", ts)),
            last_seen=float(data.get("last_seen", ts)),
            count=int(data.get("count", 1)),
            sid=int(data["sid"]),
            rev=int(data.get("rev", 1)),
            msg=str(data["msg"]),
            severity=str(data["severity"]).upper(),
            src_ip=str(data["src_ip"]),
            src_port=int(data.get("src_port", 0)),
            dst_ip=str(data["dst_ip"]),
            dst_port=int(data.get("dst_port", 0)),
            protocol=str(data["protocol"]).upper(),
            priority=int(data["priority"]) if data.get("priority") is not None else None,
            classtype=str(data["classtype"]) if data.get("classtype") is not None else None,
            application_protocol=(
                str(data["application_protocol"])
                if data.get("application_protocol") is not None
                else None
            ),
            flow_id=str(data["flow_id"]) if data.get("flow_id") is not None else None,
            matched_info=str(data.get("matched_info", "")),
            status=str(data.get("status", "active")),
        )

    def to_summary_line(self) -> str:
        return (
            f"[{self.severity}] {self.alert_id} sid={self.sid} "
            f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} "
            f"proto={self.protocol} app={self.application_protocol or 'N/A'} "
            f"flow={self.flow_id or 'N/A'} count={self.count} msg={self.msg}"
        )


@dataclass
class AlertProcessResult:
    status: str
    alert: Alert | None = None
    reason: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "errors": list(self.errors),
            "alert": self.alert.to_dict() if self.alert is not None else None,
        }
