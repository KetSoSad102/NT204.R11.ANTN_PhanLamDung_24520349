from __future__ import annotations

import json
from pathlib import Path

from ids_alert_report.config import AlertReportConfig, SeverityMapper
from ids_alert_report.manager import AlertManager
from ids_alert_report.models import Alert
from ids_rule_engine.models import DetectionEvent


def test_tc01_valid_detection_event_creates_alert_with_unique_id():
    manager = AlertManager(config=AlertReportConfig())
    ev1 = DetectionEvent(
        timestamp=1700000000.0,
        sid=10001,
        rev=1,
        msg="Directory traversal detected",
        priority=2,
        classtype="web-application-attack",
        src_ip="10.0.0.5",
        src_port=52133,
        dst_ip="192.168.1.20",
        dst_port=80,
        protocol="tcp",
        application_protocol="http",
        flow_id="F123",
        matched_info='content="../"',
    )
    ev2 = DetectionEvent(
        timestamp=1700000005.0,
        sid=10002,
        rev=1,
        msg="Malicious DNS query",
        priority=1,
        classtype="bad-unknown",
        src_ip="10.0.0.9",
        src_port=45001,
        dst_ip="8.8.8.8",
        dst_port=53,
        protocol="udp",
        application_protocol="dns",
        flow_id="F124",
        matched_info='content="|04|evil|03|com"',
    )

    res1 = manager.process_event(ev1)
    res2 = manager.process_event(ev2)

    assert res1.status == "created"
    assert res2.status == "created"
    assert isinstance(res1.alert, Alert)
    assert isinstance(res2.alert, Alert)

    a1, a2 = res1.alert, res2.alert
    assert a1.alert_id != a2.alert_id
    assert a1.sid == 10001
    assert a1.msg == "Directory traversal detected"
    assert a1.severity == "HIGH"
    assert a1.src_ip == "10.0.0.5"
    assert a1.dst_ip == "192.168.1.20"
    assert a1.protocol == "TCP"
    assert a1.application_protocol == "HTTP"
    assert a1.flow_id == "F123"
    assert a1.first_seen == 1700000000.0
    assert a1.last_seen == 1700000000.0
    assert a1.count == 1
    assert a2.severity == "CRITICAL"


def test_tc01_batch_file_writes_valid_alerts_jsonl():
    input_path = Path("TEST/EXERCISE-4/events/tc01_valid_event.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc01_valid_alert.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    manager = AlertManager()
    alerts: list[Alert] = []

    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            raw_event = json.loads(line)
            res = manager.process_event(raw_event)
            assert res.status == "created"
            assert res.alert is not None
            alerts.append(res.alert)

    assert len(alerts) == 2
    assert len({a.alert_id for a in alerts}) == 2

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in alerts:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for row in lines:
        obj = json.loads(row)
        for required_key in (
            "alert_id",
            "timestamp",
            "first_seen",
            "last_seen",
            "count",
            "sid",
            "msg",
            "severity",
            "src_ip",
            "dst_ip",
            "protocol",
            "application_protocol",
            "flow_id",
        ):
            assert required_key in obj


def test_tc02_default_priority_to_severity_mapping():
    manager = AlertManager()
    assert manager.map_priority_to_severity(1) == "CRITICAL"
    assert manager.map_priority_to_severity(2) == "HIGH"
    assert manager.map_priority_to_severity(3) == "MEDIUM"
    assert manager.map_priority_to_severity(4) == "LOW"
    assert manager.map_priority_to_severity(None) == "MEDIUM"
    assert manager.map_priority_to_severity(999) == "MEDIUM"


def test_tc02_custom_config_priority_to_severity_mapping():
    custom_cfg = AlertReportConfig(
        severity_mapping={1: "HIGH", 2: "MEDIUM", 3: "LOW"},
        default_severity="LOW",
    )
    mapper = custom_cfg.build_severity_mapper()
    assert isinstance(mapper, SeverityMapper)

    manager = AlertManager(config=custom_cfg)
    res = manager.process_event(
        DetectionEvent(
            timestamp=1700000010.0,
            sid=20099,
            rev=1,
            msg="Custom mapped event",
            priority=1,
            src_ip="10.0.0.1",
            src_port=1234,
            dst_ip="10.0.0.2",
            dst_port=80,
            protocol="TCP",
        )
    )
    assert res.status == "created"
    assert res.alert is not None
    assert res.alert.severity == "HIGH"

    res_unknown = manager.process_event(
        {
            "timestamp": 1700000011.0,
            "sid": 20100,
            "msg": "Unknown priority event",
            "priority": 7,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "protocol": "TCP",
        }
    )
    assert res_unknown.status == "created"
    assert res_unknown.alert is not None
    assert res_unknown.alert.severity == "LOW"


def test_tc02_batch_severity_mapping_from_config_writes_jsonl():
    cfg_path = Path("TEST/EXERCISE-4/config/tc02_severity_config.json")
    input_path = Path("TEST/EXERCISE-4/events/tc02_priority_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc02_severity_mapping.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    config = AlertReportConfig.from_json_file(cfg_path)
    manager = AlertManager(config=config)

    alerts: list[Alert] = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            res = manager.process_event(json.loads(line))
            assert res.status == "created"
            assert res.alert is not None
            alerts.append(res.alert)

    assert [a.severity for a in alerts] == [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "LOW",
        "MEDIUM",
        "MEDIUM",
    ]

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in alerts:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 7


def test_tc03_missing_or_invalid_fields_rejected_without_crash():
    manager = AlertManager()

    res_none = manager.process_event(None)
    assert res_none.status == "rejected"
    assert res_none.alert is None
    assert res_none.reason

    res_missing_sid = manager.process_event(
        {
            "timestamp": 1700000200.0,
            "msg": "Missing SID",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
        }
    )
    assert res_missing_sid.status == "rejected"
    assert res_missing_sid.alert is None
    assert "sid" in (res_missing_sid.reason or "")

    res_bad_ip = manager.process_event(
        {
            "timestamp": 1700000200.0,
            "sid": 30010,
            "msg": "Bad IP",
            "src_ip": "not.an.ip",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
        }
    )
    assert res_bad_ip.status == "rejected"
    assert "src_ip" in (res_bad_ip.reason or "")

    res_bad_port = manager.process_event(
        {
            "timestamp": 1700000200.0,
            "sid": 30011,
            "msg": "Port overflow",
            "src_ip": "10.0.0.5",
            "src_port": 70000,
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
        }
    )
    assert res_bad_port.status == "rejected"
    assert "src_port" in (res_bad_port.reason or "")


def test_tc03_non_strict_mode_produces_partial_alert():
    config = AlertReportConfig(strict_validation=False)
    manager = AlertManager(config=config)

    res = manager.process_event(
        {
            "timestamp": 1700000210.0,
            "sid": 30020,
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.20",
            "priority": 2,
        }
    )
    assert res.status == "partial"
    assert res.alert is not None
    assert res.alert.status == "partial"
    assert res.alert.msg == "UNKNOWN_MESSAGE"
    assert res.alert.protocol == "UNKNOWN"
    assert "msg" in (res.reason or "")
    assert "protocol" in (res.reason or "")

    res_unrecoverable = manager.process_event({"msg": "No timestamp and no sid"})
    assert res_unrecoverable.status == "rejected"
    assert res_unrecoverable.alert is None


def test_tc03_batch_mixed_invalid_and_valid_events_writes_jsonl():
    input_path = Path("TEST/EXERCISE-4/events/tc03_invalid_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc03_invalid_event.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    manager = AlertManager(config=AlertReportConfig(strict_validation=True))
    results = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            results.append(manager.process_event(json.loads(line)))

    assert len(results) == 6
    assert [r.status for r in results] == [
        "rejected",
        "rejected",
        "rejected",
        "rejected",
        "rejected",
        "created",
    ]
    assert results[-1].alert is not None
    assert results[-1].alert.sid == 30005

    with output_path.open("w", encoding="utf-8") as fp:
        for res in results:
            fp.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 6
    for row in lines[:5]:
        obj = json.loads(row)
        assert obj["status"] == "rejected"
        assert obj["alert"] is None
        assert obj["reason"]


