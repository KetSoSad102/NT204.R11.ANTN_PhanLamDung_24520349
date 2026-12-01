from __future__ import annotations

import json
from pathlib import Path

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.pipeline import IDSAlertReportPipeline
from ids_alert_report.report import ReportGenerator
from ids_alert_report.repository import AlertRepository


def test_tc14_text_and_json_report_consistency(tmp_path: Path):
    sample_path = Path("TEST/EXERCISE-4/events/tc11_report_sample_alerts.jsonl")
    repo = AlertRepository(storage_type="jsonl", storage_path=sample_path)
    generator = ReportGenerator(repository=repo, config=AlertReportConfig(report_top_n=3))

    report = generator.generate(from_time=1763164800.0, to_time=1763173000.0)
    txt_file = tmp_path / "report.txt"
    json_file = tmp_path / "report.json"

    generator.export_text(report, txt_file)
    generator.export_json(report, json_file)

    text_content = txt_file.read_text(encoding="utf-8")
    json_data = json.loads(json_file.read_text(encoding="utf-8"))

    assert "IDS SECURITY REPORT" in text_content
    assert "Period: 2025-11-15 00:00 -> 2025-11-15 02:16" in text_content
    assert "Total alerts: 6 | Total events: 16" in text_content
    assert "Critical: 1 | High: 2 | Medium: 2 | Low: 1" in text_content
    assert "Top SID: 10001 (7) | Top source: 10.0.0.5 (7)" in text_content

    assert json_data["total_alerts"] == 6
    assert json_data["total_count"] == 16
    assert json_data["severity_distribution"]["CRITICAL"] == 1
    assert json_data["severity_distribution"]["HIGH"] == 2
    assert json_data["top_sids"][0]["sid"] == 10001
    assert json_data["top_src_ips"][0]["ip"] == "10.0.0.5"


def test_tc14_empty_report_text_and_json_no_crash(tmp_path: Path):
    repo = AlertRepository(storage_type="jsonl", storage_path=tmp_path / "empty.jsonl")
    generator = ReportGenerator(repository=repo)
    report = generator.generate(from_time=1763164800.0, to_time=1763173000.0)

    text_out = generator.render_text(report)
    json_out = json.loads(generator.render_json(report))

    assert "Total alerts: 0 | Total events: 0" in text_out
    assert "Top SID: N/A | Top source: N/A" in text_out
    assert json_out["total_alerts"] == 0
    assert json_out["total_count"] == 0


def test_tc14_full_end_to_end_pcap_rules_to_alert_repository_and_report():
    cfg_path = Path("TEST/EXERCISE-4/config/tc14_e2e_config.json")
    pcap_path = Path("TEST/EXERCISE-4/pcap/tc14_e2e.pcap")
    rules_path = Path("TEST/EXERCISE-4/rules/tc14_e2e.rules")
    text_out_path = Path("TEST/EXERCISE-4/result/tc14_report.txt")
    json_out_path = Path("TEST/EXERCISE-4/result/tc14_report.json")

    config = AlertReportConfig.from_json_file(cfg_path)
    pipeline = IDSAlertReportPipeline(config=config)

    run_summary = pipeline.run_pcap(
        pcap_path=pcap_path,
        rules_path=rules_path,
        clear_repository=True,
    )
    assert run_summary["packets_processed"] == 5
    assert run_summary["detection_events_count"] == 5

    statuses = [res.status for res in run_summary["process_results"]]
    assert statuses == ["created", "aggregated", "created", "suppressed", "created"]

    stored_alerts = pipeline.repository.load_all()
    assert len(stored_alerts) == 3
    assert all(a.sid != 140003 for a in stored_alerts)

    report = pipeline.generate_report(
        from_time=1763164800.0,
        to_time=1763169000.0,
        text_output_path=text_out_path,
        json_output_path=json_out_path,
    )

    assert report.total_alerts == 3
    assert report.total_count == 4
    assert report.severity_distribution == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert report.top_sids[0]["sid"] == 140001
    assert report.top_sids[0]["event_count"] == 3
    assert report.top_src_ips[0]["ip"] == "10.0.0.5"
    assert report.top_src_ips[0]["event_count"] == 3
    assert report.protocol_stats == {"TCP": 2, "UDP": 1}
    assert report.application_protocol_stats == {"HTTP": 2, "DNS": 1}
    assert len(report.timeline) == 2

    text_content = text_out_path.read_text(encoding="utf-8")
    json_content = json.loads(json_out_path.read_text(encoding="utf-8"))
    assert "Total alerts: 3 | Total events: 4" in text_content
    assert "Top SID: 140001 (3) | Top source: 10.0.0.5 (3)" in text_content
    assert json_content["total_alerts"] == report.total_alerts
    assert json_content["total_count"] == report.total_count
