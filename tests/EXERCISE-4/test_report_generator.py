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


def test_tc12_top_n_sid_classtype_and_ip_rankings():
    sample_path = Path("TEST/EXERCISE-4/events/tc11_report_sample_alerts.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc12_top_sid_ip.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    repo = AlertRepository(storage_type="jsonl", storage_path=sample_path)
    generator = ReportGenerator(repository=repo, config=AlertReportConfig(report_top_n=2))

    report = generator.generate(from_time=1763164800.0, to_time=1763173000.0)
    assert len(report.top_sids) == 2
    assert [item["sid"] for item in report.top_sids] == [10001, 10003]
    assert report.top_sids[0]["alert_count"] == 2
    assert report.top_sids[0]["event_count"] == 7

    assert len(report.top_classtypes) == 2
    assert [item["classtype"] for item in report.top_classtypes] == [
        "bad-unknown",
        "web-application-attack",
    ]

    assert [item["ip"] for item in report.top_src_ips] == ["10.0.0.5", "10.0.0.10"]
    assert report.top_src_ips[0]["event_count"] == 7
    assert report.top_src_ips[1]["event_count"] == 5

    assert [item["ip"] for item in report.top_dst_ips] == ["192.168.1.20", "8.8.8.8"]
    assert report.top_dst_ips[0]["event_count"] == 8
    assert report.top_dst_ips[1]["event_count"] == 7

    report_top1 = generator.generate(top_n=1)
    assert len(report_top1.top_sids) == 1
    assert len(report_top1.top_src_ips) == 1
    assert len(report_top1.top_dst_ips) == 1

    output_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    loaded = json.loads(output_path.read_text(encoding="utf-8"))
    assert len(loaded["top_sids"]) == 2
    assert loaded["top_src_ips"][0]["ip"] == "10.0.0.5"


def test_tc13_protocol_and_time_series_statistics():
    sample_path = Path("TEST/EXERCISE-4/events/tc11_report_sample_alerts.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc13_protocol_time_stats.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    repo = AlertRepository(storage_type="jsonl", storage_path=sample_path)
    generator = ReportGenerator(repository=repo, config=AlertReportConfig(time_bucket="hour"))

    report_hour = generator.generate(from_time=1763164800.0, to_time=1763173000.0)
    assert report_hour.protocol_stats == {"TCP": 4, "UDP": 2}
    assert report_hour.application_protocol_stats == {"HTTP": 3, "DNS": 2, "SMTP": 1}
    assert report_hour.timeline == [
        {"bucket": "2025-11-15 00:00", "alert_count": 2, "event_count": 5},
        {"bucket": "2025-11-15 01:00", "alert_count": 2, "event_count": 5},
        {"bucket": "2025-11-15 02:00", "alert_count": 2, "event_count": 6},
    ]

    report_min = generator.generate(
        from_time=1763164800.0,
        to_time=1763173000.0,
        time_bucket="minute",
    )
    assert len(report_min.timeline) == 6
    assert report_min.timeline[0] == {
        "bucket": "2025-11-15 00:01",
        "alert_count": 1,
        "event_count": 4,
    }
    assert sum(row["alert_count"] for row in report_min.timeline) == report_min.total_alerts
    assert sum(row["event_count"] for row in report_min.timeline) == report_min.total_count

    output_path.write_text(
        json.dumps(report_hour.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    loaded = json.loads(output_path.read_text(encoding="utf-8"))
    assert loaded["protocol_stats"]["TCP"] == 4
    assert len(loaded["timeline"]) == 3


