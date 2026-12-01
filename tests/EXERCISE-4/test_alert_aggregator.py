from __future__ import annotations

import json
from pathlib import Path

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.manager import AlertManager


def test_tc06_distinct_events_create_independent_alerts():
    cfg = AlertReportConfig(aggregation_enabled=True, aggregation_window=60.0)
    manager = AlertManager(config=cfg)

    r1 = manager.process_event(
        {
            "timestamp": 1700000500.0,
            "sid": 60010,
            "msg": "Rule A",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r2 = manager.process_event(
        {
            "timestamp": 1700000505.0,
            "sid": 60011,
            "msg": "Rule B",
            "src_ip": "10.0.0.5",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r3 = manager.process_event(
        {
            "timestamp": 1700000506.0,
            "sid": 60010,
            "msg": "Rule A from other source",
            "src_ip": "10.0.0.99",
            "dst_ip": "192.168.1.20",
            "protocol": "TCP",
            "priority": 2,
        }
    )

    assert r1.status == "created"
    assert r2.status == "created"
    assert r3.status == "created"
    alerts = manager.get_alerts()
    assert len(alerts) == 3
    assert len({a.alert_id for a in alerts}) == 3
    assert all(a.count == 1 for a in alerts)


def test_tc06_aggregation_disabled_keeps_every_event_separate():
    cfg = AlertReportConfig(aggregation_enabled=False, aggregation_window=60.0)
    manager = AlertManager(config=cfg)

    ev = {
        "timestamp": 1700000510.0,
        "sid": 60020,
        "msg": "Same Event",
        "src_ip": "10.0.0.5",
        "dst_ip": "192.168.1.20",
        "protocol": "TCP",
        "priority": 2,
    }
    r1 = manager.process_event(ev)
    r2 = manager.process_event(dict(ev, timestamp=1700000511.0))

    assert r1.status == "created"
    assert r2.status == "created"
    alerts = manager.get_alerts()
    assert len(alerts) == 2
    assert alerts[0].alert_id != alerts[1].alert_id
    assert alerts[0].count == 1 and alerts[1].count == 1


def test_tc06_batch_distinct_events_writes_jsonl():
    input_path = Path("TEST/EXERCISE-4/events/tc06_distinct_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc06_distinct_alerts.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    cfg = AlertReportConfig(aggregation_enabled=True, aggregation_window=60.0)
    manager = AlertManager(config=cfg)

    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            res = manager.process_event(json.loads(line))
            assert res.status == "created"

    alerts = manager.get_alerts()
    assert len(alerts) == 4
    assert len({(a.sid, a.src_ip, a.dst_ip) for a in alerts}) == 4

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in alerts:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4


def test_tc07_repeated_events_within_window_aggregate_accurately():
    cfg = AlertReportConfig(aggregation_enabled=True, aggregation_window=60.0)
    manager = AlertManager(config=cfg)

    r1 = manager.process_event(
        {
            "timestamp": 1000.0,
            "sid": 70010,
            "msg": "HTTP Flood",
            "src_ip": "10.0.0.5",
            "src_port": 50001,
            "dst_ip": "192.168.1.20",
            "dst_port": 80,
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r2 = manager.process_event(
        {
            "timestamp": 1020.0,
            "sid": 70010,
            "msg": "HTTP Flood",
            "src_ip": "10.0.0.5",
            "src_port": 50002,
            "dst_ip": "192.168.1.20",
            "dst_port": 80,
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r3 = manager.process_event(
        {
            "timestamp": 1060.0,
            "sid": 70010,
            "msg": "HTTP Flood",
            "src_ip": "10.0.0.5",
            "src_port": 50003,
            "dst_ip": "192.168.1.20",
            "dst_port": 80,
            "protocol": "TCP",
            "priority": 2,
        }
    )

    assert r1.status == "created"
    assert r2.status == "aggregated"
    assert r3.status == "aggregated"
    assert r1.alert is not None and r2.alert is not None and r3.alert is not None
    assert r1.alert.alert_id == r2.alert.alert_id == r3.alert.alert_id

    alerts = manager.get_alerts()
    assert len(alerts) == 1
    agg = alerts[0]
    assert agg.count == 3
    assert agg.first_seen == 1000.0
    assert agg.last_seen == 1060.0
    assert manager.aggregator.aggregated_events_count == 2
    assert manager.aggregator.get_total_event_count() == 3


def test_tc07_batch_repeated_in_window_writes_jsonl():
    cfg_path = Path("TEST/EXERCISE-4/config/tc07_aggregation.json")
    input_path = Path("TEST/EXERCISE-4/events/tc07_repeated_in_window.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc07_aggregate_in_window.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    config = AlertReportConfig.from_json_file(cfg_path)
    manager = AlertManager(config=config)

    statuses = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            res = manager.process_event(json.loads(line))
            statuses.append(res.status)

    assert statuses == [
        "created",
        "aggregated",
        "aggregated",
        "aggregated",
        "created",
        "aggregated",
    ]

    alerts = manager.get_alerts()
    assert len(alerts) == 2
    assert manager.aggregator.get_total_event_count() == 6

    a_ssh = alerts[0]
    assert a_ssh.sid == 70001
    assert a_ssh.count == 4
    assert a_ssh.first_seen == 1700000600.0
    assert a_ssh.last_seen == 1700000630.0

    a_dns = alerts[1]
    assert a_dns.sid == 70002
    assert a_dns.count == 2
    assert a_dns.first_seen == 1700000610.0
    assert a_dns.last_seen == 1700000625.0

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in alerts:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2


def test_tc08_event_outside_window_creates_new_alert_group():
    cfg = AlertReportConfig(aggregation_enabled=True, aggregation_window=30.0)
    manager = AlertManager(config=cfg)

    r1 = manager.process_event(
        {
            "timestamp": 2000.0,
            "sid": 80010,
            "msg": "Port Scan",
            "src_ip": "10.0.0.8",
            "dst_ip": "192.168.1.50",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r2 = manager.process_event(
        {
            "timestamp": 2010.0,
            "sid": 80010,
            "msg": "Port Scan",
            "src_ip": "10.0.0.8",
            "dst_ip": "192.168.1.50",
            "protocol": "TCP",
            "priority": 2,
        }
    )
    r3 = manager.process_event(
        {
            "timestamp": 2030.1,
            "sid": 80010,
            "msg": "Port Scan",
            "src_ip": "10.0.0.8",
            "dst_ip": "192.168.1.50",
            "protocol": "TCP",
            "priority": 2,
        }
    )

    assert r1.status == "created"
    assert r2.status == "aggregated"
    assert r3.status == "created"
    assert r1.alert is not None and r3.alert is not None
    assert r1.alert.alert_id != r3.alert.alert_id

    alerts = manager.get_alerts()
    assert len(alerts) == 2
    assert alerts[0].count == 2
    assert alerts[0].first_seen == 2000.0
    assert alerts[0].last_seen == 2010.0
    assert alerts[1].count == 1
    assert alerts[1].first_seen == 2030.1
    assert alerts[1].last_seen == 2030.1
    assert manager.aggregator.window_rollovers_count == 1


def test_tc08_batch_outside_window_writes_jsonl():
    cfg_path = Path("TEST/EXERCISE-4/config/tc07_aggregation.json")
    input_path = Path("TEST/EXERCISE-4/events/tc08_outside_window.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc08_outside_window.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    config = AlertReportConfig.from_json_file(cfg_path)
    manager = AlertManager(config=config)

    statuses = []
    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            res = manager.process_event(json.loads(line))
            statuses.append(res.status)

    assert statuses == [
        "created",
        "aggregated",
        "created",
        "aggregated",
        "created",
    ]

    alerts = manager.get_alerts()
    assert len(alerts) == 3
    assert manager.aggregator.get_total_event_count() == 5
    assert alerts[0].count == 2
    assert alerts[0].first_seen == 1700000700.0
    assert alerts[0].last_seen == 1700000715.0
    assert alerts[1].count == 2
    assert alerts[1].first_seen == 1700000731.0
    assert alerts[1].last_seen == 1700000745.0
    assert alerts[2].count == 1
    assert alerts[2].first_seen == 1700000770.0
    assert alerts[2].last_seen == 1700000770.0

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in alerts:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3


