from __future__ import annotations

import json
from pathlib import Path

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.filter import AlertFilter
from ids_alert_report.manager import AlertManager
from ids_alert_report.models import Alert


def test_tc04_filter_below_minimum_severity_drops_low_and_medium():
    cfg = AlertReportConfig(minimum_severity="HIGH")
    manager = AlertManager(config=cfg)

    events = [
        {
            "timestamp": 1700000300.0,
            "sid": 40101,
            "msg": "Low alert",
            "src_ip": "10.0.0.1",
            "dst_ip": "192.168.1.1",
            "protocol": "TCP",
            "priority": 4,
        },
        {
            "timestamp": 1700000301.0,
            "sid": 40102,
            "msg": "Medium alert",
            "src_ip": "10.0.0.1",
            "dst_ip": "192.168.1.1",
            "protocol": "TCP",
            "priority": 3,
        },
        {
            "timestamp": 1700000302.0,
            "sid": 40103,
            "msg": "High alert",
            "src_ip": "10.0.0.1",
            "dst_ip": "192.168.1.1",
            "protocol": "TCP",
            "priority": 2,
        },
        {
            "timestamp": 1700000303.0,
            "sid": 40104,
            "msg": "Critical alert",
            "src_ip": "10.0.0.1",
            "dst_ip": "192.168.1.1",
            "protocol": "TCP",
            "priority": 1,
        },
    ]

    results = [manager.process_event(ev) for ev in events]
    assert results[0].status == "filtered"
    assert results[0].alert is None
    assert results[1].status == "filtered"
    assert results[1].alert is None
    assert results[2].status == "created"
    assert results[2].alert is not None and results[2].alert.severity == "HIGH"
    assert results[3].status == "created"
    assert results[3].alert is not None and results[3].alert.severity == "CRITICAL"


def test_tc04_filter_alerts_standalone():
    cfg = AlertReportConfig(minimum_severity="MEDIUM")
    flt = AlertFilter(config=cfg)
    alerts = [
        Alert(
            alert_id="A1",
            timestamp=10.0,
            first_seen=10.0,
            last_seen=10.0,
            count=1,
            sid=1,
            rev=1,
            msg="Low",
            severity="LOW",
            src_ip="1.1.1.1",
            src_port=10,
            dst_ip="2.2.2.2",
            dst_port=80,
            protocol="TCP",
        ),
        Alert(
            alert_id="A2",
            timestamp=11.0,
            first_seen=11.0,
            last_seen=11.0,
            count=1,
            sid=2,
            rev=1,
            msg="Medium",
            severity="MEDIUM",
            src_ip="1.1.1.1",
            src_port=11,
            dst_ip="2.2.2.2",
            dst_port=80,
            protocol="TCP",
        ),
    ]
    kept = flt.filter_alerts(alerts)
    assert [a.alert_id for a in kept] == ["A2"]
    assert flt.filtered_count == 1
    assert flt.passed_count == 1


def test_tc04_batch_filter_severity_from_config_writes_jsonl():
    cfg_path = Path("TEST/EXERCISE-4/config/tc04_filter_severity.json")
    input_path = Path("TEST/EXERCISE-4/events/tc04_filter_severity_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc04_filter_severity.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    config = AlertReportConfig.from_json_file(cfg_path)
    manager = AlertManager(config=config)

    results = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            results.append(manager.process_event(json.loads(line)))

    assert [r.status for r in results] == ["created", "created", "filtered", "filtered"]
    kept_sids = [r.alert.sid for r in results if r.alert is not None]
    assert kept_sids == [40001, 40002]

    with output_path.open("w", encoding="utf-8") as fp:
        for res in results:
            fp.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4


def test_tc05_sid_suppression_prevents_normal_alert_creation():
    cfg = AlertReportConfig(suppressed_sids=[50010, 50020])
    manager = AlertManager(config=cfg)

    res_sup = manager.process_event(
        {
            "timestamp": 1700000400.0,
            "sid": 50010,
            "msg": "Noisy heartbeat",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "priority": 1,
        }
    )
    res_ok = manager.process_event(
        {
            "timestamp": 1700000401.0,
            "sid": 50011,
            "msg": "Real exploit",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "priority": 1,
        }
    )

    assert res_sup.status == "suppressed"
    assert res_sup.alert is None
    assert "50010" in (res_sup.reason or "")
    assert res_ok.status == "created"
    assert res_ok.alert is not None and res_ok.alert.sid == 50011


def test_tc05_ip_cidr_and_protocol_filtering():
    cfg = AlertReportConfig(
        blocked_src_ips=["172.16.10.0/24"],
        blocked_dst_ips=["192.168.1.250"],
        allowed_protocols=["TCP"],
    )
    manager = AlertManager(config=cfg)

    r_src = manager.process_event(
        {
            "timestamp": 1700000410.0,
            "sid": 50101,
            "msg": "Blocked src CIDR",
            "src_ip": "172.16.10.99",
            "dst_ip": "192.168.1.10",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r_dst = manager.process_event(
        {
            "timestamp": 1700000411.0,
            "sid": 50102,
            "msg": "Blocked dst IP",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.250",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r_proto = manager.process_event(
        {
            "timestamp": 1700000412.0,
            "sid": 50103,
            "msg": "Filtered UDP",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.10",
            "protocol": "UDP",
            "priority": 2,
        }
    )

    assert r_src.status == "filtered" and r_src.alert is None
    assert r_dst.status == "filtered" and r_dst.alert is None
    assert r_proto.status == "filtered" and r_proto.alert is None


def test_tc05_batch_filter_sid_and_attributes_writes_jsonl():
    cfg_path = Path("TEST/EXERCISE-4/config/tc05_filter_sid.json")
    input_path = Path("TEST/EXERCISE-4/events/tc05_filter_sid_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc05_filter_sid.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    config = AlertReportConfig.from_json_file(cfg_path)
    manager = AlertManager(config=config)

    results = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            results.append(manager.process_event(json.loads(line)))

    assert [r.status for r in results] == [
        "created",
        "suppressed",
        "filtered",
        "suppressed",
        "filtered",
        "created",
    ]
    kept_sids = [r.alert.sid for r in results if r.alert is not None]
    assert kept_sids == [50001, 50006]
    assert manager.alert_filter.suppressed_count == 2
    assert manager.alert_filter.filtered_count == 2
    assert manager.alert_filter.passed_count == 2

    with output_path.open("w", encoding="utf-8") as fp:
        for res in results:
            fp.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 6

