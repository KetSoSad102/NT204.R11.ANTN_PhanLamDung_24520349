from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_SEVERITY_MAPPING: dict[int, str] = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
    4: "LOW",
}

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class SeverityMapper:
    def __init__(
        self,
        mapping: dict[int, str] | None = None,
        default_severity: str = "MEDIUM",
        ranks: dict[str, int] | None = None,
    ) -> None:
        source_mapping = mapping if mapping is not None else DEFAULT_SEVERITY_MAPPING
        self.mapping: dict[int, str] = {
            int(k): str(v).strip().upper() for k, v in source_mapping.items()
        }
        self.default_severity: str = str(default_severity).strip().upper()
        self.ranks: dict[str, int] = (
            {str(k).strip().upper(): int(v) for k, v in ranks.items()}
            if ranks is not None
            else dict(SEVERITY_RANK)
        )

    def map_priority(self, priority: int | str | None) -> str:
        if priority is None or priority == "":
            return self.default_severity
        try:
            prio_int = int(priority)
        except (TypeError, ValueError):
            return self.default_severity
        return self.mapping.get(prio_int, self.default_severity)

    def get_rank(self, severity: str | None) -> int:
        if not severity:
            return 0
        return self.ranks.get(str(severity).strip().upper(), 0)


@dataclass
class AlertReportConfig:
    severity_mapping: dict[int, str] = field(
        default_factory=lambda: dict(DEFAULT_SEVERITY_MAPPING)
    )
    default_severity: str = "MEDIUM"
    minimum_severity: str = "LOW"
    suppressed_sids: list[int] = field(default_factory=list)
    allowed_protocols: list[str] = field(default_factory=list)
    blocked_src_ips: list[str] = field(default_factory=list)
    blocked_dst_ips: list[str] = field(default_factory=list)
    aggregation_enabled: bool = True
    aggregation_window: float = 60.0
    aggregation_key_fields: tuple[str, ...] = ("sid", "src_ip", "dst_ip")
    storage_type: str = "jsonl"
    storage_path: str = "TEST/EXERCISE-4/storage/alerts.jsonl"
    report_top_n: int = 5
    time_bucket: str = "hour"
    strict_validation: bool = True

    def build_severity_mapper(self) -> SeverityMapper:
        return SeverityMapper(
            mapping=self.severity_mapping,
            default_severity=self.default_severity,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AlertReportConfig:
        raw_mapping = data.get("severity_mapping")
        if isinstance(raw_mapping, dict):
            mapping = {int(k): str(v).strip().upper() for k, v in raw_mapping.items()}
        else:
            mapping = dict(DEFAULT_SEVERITY_MAPPING)

        raw_key_fields = data.get("aggregation_key_fields")
        key_fields = (
            tuple(str(x) for x in raw_key_fields)
            if isinstance(raw_key_fields, (list, tuple))
            else ("sid", "src_ip", "dst_ip")
        )

        return cls(
            severity_mapping=mapping,
            default_severity=str(data.get("default_severity", "MEDIUM")).strip().upper(),
            minimum_severity=str(data.get("minimum_severity", "LOW")).strip().upper(),
            suppressed_sids=[int(x) for x in data.get("suppressed_sids", [])],
            allowed_protocols=[str(x).strip().upper() for x in data.get("allowed_protocols", [])],
            blocked_src_ips=[str(x).strip() for x in data.get("blocked_src_ips", [])],
            blocked_dst_ips=[str(x).strip() for x in data.get("blocked_dst_ips", [])],
            aggregation_enabled=bool(data.get("aggregation_enabled", True)),
            aggregation_window=float(data.get("aggregation_window", 60.0)),
            aggregation_key_fields=key_fields,
            storage_type=str(data.get("storage_type", "jsonl")).strip().lower(),
            storage_path=str(data.get("storage_path", "TEST/EXERCISE-4/storage/alerts.jsonl")),
            report_top_n=int(data.get("report_top_n", 5)),
            time_bucket=str(data.get("time_bucket", "hour")).strip().lower(),
            strict_validation=bool(data.get("strict_validation", True)),
        )

    @classmethod
    def from_json_file(cls, path: str | Path) -> AlertReportConfig:
        with Path(path).open("r", encoding="utf-8") as fp:
            data = json.load(fp)
        return cls.from_dict(data)
