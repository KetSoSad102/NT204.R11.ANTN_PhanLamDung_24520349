from __future__ import annotations

import json
from pathlib import Path

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.report import ReportGenerator, SecurityReport
from ids_alert_report.repository import AlertRepository


def test_tc11_empty_repository_returns_valid_empty_report_without_crash(tmp_path: Path):
    repo = AlertRepository(storage_type="jsonl", storage_path=tmp_path / "missing.jsonl")
    generator = ReportGenerator(repository=repo)

    report = generator.generate(from_time=1763160000.0, to_time=1763200000.0)
    assert isinstance(report, SecurityReport)
    assert report.total_alerts == 0
    assert report.total_count == 0
    assert report.severity_distribution == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }


def test_tc11_severity_statistics_and_totals_accurate():
    sample_path = Path("TEST/EXERCISE-4/events/tc11_report_sample_alerts.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc11_severity_stats.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    repo = AlertRepository(storage_type="jsonl", storage_path=sample_path)
    generator = ReportGenerator(repository=repo, config=AlertReportConfig(report_top_n=3))

    report = generator.generate(from_time=1763164800.0, to_time=1763173000.0)
    assert report.total_alerts == 6
    assert report.total_count == 16
    assert report.severity_distribution == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 2,
        "LOW": 1,
    }
    assert sum(report.severity_distribution.values()) == report.total_alerts
    assert report.severity_event_counts == {
        "CRITICAL": 1,
        "HIGH": 7,
        "MEDIUM": 7,
        "LOW": 1,
    }
    assert sum(report.severity_event_counts.values()) == report.total_count

    output_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    loaded = json.loads(output_path.read_text(encoding="utf-8"))
    assert loaded["total_alerts"] == 6
    assert loaded["total_count"] == 16
    assert loaded["severity_distribution"]["HIGH"] == 2
