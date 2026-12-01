from __future__ import annotations

from pathlib import Path
from typing import Any

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.manager import AlertManager
from ids_alert_report.models import Alert, AlertProcessResult
from ids_alert_report.report import ReportGenerator, SecurityReport
from ids_alert_report.repository import AlertRepository
from ids_parser.capture import iter_packets
from ids_parser.flow_tracker import FlowTracker
from ids_rule_engine.evaluator import RuleEvaluationEngine
from ids_rule_engine.loader import RuleLoader
from ids_rule_engine.models import DetectionEvent
from ids_rule_engine.parser import RuleParser
from main import build_event


class IDSAlertReportPipeline:
    def __init__(self, config: AlertReportConfig | None = None) -> None:
        self.config: AlertReportConfig = config or AlertReportConfig()
        self.manager: AlertManager = AlertManager(config=self.config)
        self.repository: AlertRepository = AlertRepository(config=self.config)
        self.report_generator: ReportGenerator = ReportGenerator(
            repository=self.repository,
            config=self.config,
        )

    def process_detection_events(
        self, events: list[DetectionEvent | dict[str, Any]]
    ) -> list[AlertProcessResult]:
        results: list[AlertProcessResult] = []
        for event in events:
            res = self.manager.process_event(event)
            results.append(res)
            if res.alert is not None and res.status in ("created", "aggregated", "partial"):
                self.repository.save(res.alert)
        return results

    def run_pcap(
        self,
        pcap_path: str | Path,
        rules_path: str | Path,
        clear_repository: bool = True,
    ) -> dict[str, Any]:
        if clear_repository:
            self.repository.clear()

        loader = RuleLoader()
        parser = RuleParser()
        rules = parser.parse_rules(loader.load_file(Path(rules_path)))

        tracker = FlowTracker()
        engine = RuleEvaluationEngine(rules=rules, flow_tracker=tracker)

        detection_events: list[DetectionEvent] = []
        process_results: list[AlertProcessResult] = []
        packet_count = 0

        for idx, captured in enumerate(iter_packets(pcap=str(pcap_path)), start=1):
            packet_count += 1
            norm_event = build_event(idx, captured, flow_tracker=tracker)
            matched_events = engine.evaluate_event(norm_event)
            for det_event in matched_events:
                detection_events.append(det_event)
                res = self.manager.process_event(det_event)
                process_results.append(res)
                if res.alert is not None and res.status in ("created", "aggregated", "partial"):
                    self.repository.save(res.alert)

        persisted_alerts: list[Alert] = self.repository.load_all()
        return {
            "packets_processed": packet_count,
            "detection_events_count": len(detection_events),
            "process_results": process_results,
            "alerts": persisted_alerts,
        }

    def generate_report(
        self,
        from_time: float | None = None,
        to_time: float | None = None,
        top_n: int | None = None,
        time_bucket: str | None = None,
        text_output_path: str | Path | None = None,
        json_output_path: str | Path | None = None,
    ) -> SecurityReport:
        report = self.report_generator.generate(
            from_time=from_time,
            to_time=to_time,
            top_n=top_n,
            time_bucket=time_bucket,
        )
        if text_output_path is not None:
            self.report_generator.export_text(report, text_output_path)
        if json_output_path is not None:
            self.report_generator.export_json(report, json_output_path)
        return report
