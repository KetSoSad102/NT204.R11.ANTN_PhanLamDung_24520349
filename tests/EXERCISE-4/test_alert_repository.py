from __future__ import annotations

import json
from pathlib import Path

import pytest

from ids_alert_report.config import AlertReportConfig
from ids_alert_report.manager import AlertManager
from ids_alert_report.models import Alert
from ids_alert_report.repository import AlertRepository


def test_tc09_jsonl_repository_save_and_reload_preserves_all_fields(tmp_path: Path):
    storage_file = tmp_path / "alerts.jsonl"
    repo = AlertRepository(storage_type="jsonl", storage_path=storage_file)

    a1 = Alert(
        alert_id="A000101",
        timestamp=1700000801.0,
        first_seen=1700000801.0,
        last_seen=1700000815.0,
        count=3,
        sid=90001,
        rev=2,
        msg="SQL Injection",
        severity="HIGH",
        src_ip="10.0.0.5",
        src_port=52100,
        dst_ip="192.168.1.20",
        dst_port=80,
        protocol="TCP",
        priority=2,
        classtype="web-application-attack",
        application_protocol="HTTP",
        flow_id="F901",
        matched_info='content="UNION"',
        status="active",
    )
    repo.save(a1)

    loaded = repo.load_all()
    assert len(loaded) == 1
    assert loaded[0] == a1

    a1.count = 4
    a1.last_seen = 1700000825.0
    repo.save(a1)

    reloaded = repo.load_all()
    assert len(reloaded) == 1
    assert reloaded[0].count == 4
    assert reloaded[0].last_seen == 1700000825.0


def test_tc09_sqlite_repository_save_and_reload_preserves_all_fields(tmp_path: Path):
    db_file = tmp_path / "alerts.db"
    cfg = AlertReportConfig(storage_type="sqlite", storage_path=str(db_file))
    repo = AlertRepository(config=cfg)

    a1 = Alert(
        alert_id="A000201",
        timestamp=1700000801.0,
        first_seen=1700000801.0,
        last_seen=1700000815.0,
        count=2,
        sid=90002,
        rev=1,
        msg="DNS Tunneling",
        severity="CRITICAL",
        src_ip="10.0.0.9",
        src_port=44123,
        dst_ip="8.8.8.8",
        dst_port=53,
        protocol="UDP",
        priority=1,
        classtype="trojan-activity",
        application_protocol="DNS",
        flow_id="F903",
        matched_info='content="|03|bad"',
        status="active",
    )
    repo.save(a1)

    loaded = repo.load_all()
    assert len(loaded) == 1
    assert loaded[0] == a1


def test_tc09_unsupported_storage_type_raises():
    with pytest.raises(ValueError):
        AlertRepository(storage_type="mysql", storage_path="tmp.db")


def test_tc09_end_to_end_repository_persistence_and_short_export(tmp_path: Path):
    input_path = Path("TEST/EXERCISE-4/events/tc09_repository_events.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc09_repository.jsonl")
    short_out = tmp_path / "short_alerts.txt"

    cfg = AlertReportConfig(
        aggregation_enabled=True,
        aggregation_window=60.0,
        storage_type="jsonl",
        storage_path=str(output_path),
    )
    manager = AlertManager(config=cfg)
    repo = AlertRepository(config=cfg)
    repo.clear()

    with input_path.open("r", encoding="utf-8") as fp:
        for line in fp:
            if not line.strip():
                continue
            res = manager.process_event(json.loads(line))
            if res.alert is not None:
                repo.save(res.alert)

    persisted = repo.load_all()
    assert len(persisted) == 2
    assert persisted[0].sid == 90001 and persisted[0].count == 2
    assert persisted[1].sid == 90002 and persisted[1].count == 1

    lines = repo.export_short_alerts(output_path=short_out)
    assert len(lines) == 2
    assert "[HIGH]" in lines[0] and "sid=90001" in lines[0] and "count=2" in lines[0]
    assert short_out.exists()


@pytest.mark.parametrize("backend", ["jsonl", "sqlite"])
def test_tc10_query_time_range_and_multi_criteria_parity(tmp_path: Path, backend: str):
    source_path = Path("TEST/EXERCISE-4/events/tc10_query_alerts.jsonl")
    sample_alerts = [
        Alert.from_dict(json.loads(line))
        for line in source_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    storage_file = tmp_path / (f"alerts.{backend if backend == 'jsonl' else 'db'}")
    repo = AlertRepository(storage_type=backend, storage_path=storage_file)
    repo.save_all(sample_alerts, overwrite=True)

    q_time_sev = repo.query(
        from_time=1700001005.0,
        to_time=1700002100.0,
        severity="HIGH",
    )
    assert [a.alert_id for a in q_time_sev] == ["A001001", "A001003", "A001004"]

    q_time_sid_src = repo.query(
        from_time=1700001000.0,
        to_time=1700002500.0,
        sid=10001,
        src_ip="10.0.0.5",
    )
    assert [a.alert_id for a in q_time_sid_src] == ["A001001"]

    q_dst_proto = repo.query(
        dst_ip="192.168.1.20",
        protocol="TCP",
    )
    assert [a.alert_id for a in q_dst_proto] == ["A001001", "A001004"]

    q_empty = repo.query(from_time=1700099999.0, to_time=1700100000.0)
    assert q_empty == []


def test_tc10_batch_query_writes_jsonl(tmp_path: Path):
    source_path = Path("TEST/EXERCISE-4/events/tc10_query_alerts.jsonl")
    output_path = Path("TEST/EXERCISE-4/result/tc10_query.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    repo = AlertRepository(storage_type="jsonl", storage_path=source_path)
    matched = repo.query(
        from_time=1700001000.0,
        to_time=1700002200.0,
        severity=["HIGH", "CRITICAL"],
        src_ip="10.0.0.5",
    )
    assert [a.alert_id for a in matched] == ["A001001", "A001002"]

    with output_path.open("w", encoding="utf-8") as fp:
        for alert in matched:
            fp.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    lines = output_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

