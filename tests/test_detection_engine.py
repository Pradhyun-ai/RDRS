from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Event
from app.detectors import detection_engine as detection_module
from app.detectors.detection_engine import DetectionEngine


@pytest.fixture
def engine():
    return DetectionEngine()


@pytest.fixture
def db_session(monkeypatch):
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=test_engine)

    TestingSession = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
    )

    monkeypatch.setattr(
        detection_module,
        "SessionLocal",
        TestingSession,
    )

    with TestingSession() as session:
        yield session

    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


def make_event(
    event_type,
    file_path,
    previous_path=None,
    extension=None,
):
    return {
        "event_type": event_type,
        "file_path": file_path,
        "previous_path": previous_path,
        "timestamp": datetime.now(timezone.utc),
        "extension": extension,
    }


def test_get_recent_events_returns_database_events(engine, db_session):
    event = Event(
        event_type="modified",
        file_path="data/sandbox/test.txt",
        extension=".txt",
    )
    db_session.add(event)
    db_session.commit()

    events = engine.get_recent_events()

    assert len(events) == 1
    assert events[0]["event_type"] == "modified"
    assert events[0]["file_path"] == "data/sandbox/test.txt"


def test_calculate_entropy_returns_none_when_no_files(engine):
    assert engine.calculate_entropy([]) is None


def test_calculate_entropy_only_checks_sandbox(
    engine, monkeypatch, tmp_path
):
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("test data")

    monkeypatch.setattr(detection_module, "BASE_DIR", tmp_path)

    def should_not_be_called(path):
        raise AssertionError("Outside sandbox file was inspected")

    monkeypatch.setattr(
        detection_module,
        "calculate_file_entropy",
        should_not_be_called,
    )

    events = [
        make_event("modified", str(outside_file))
    ]

    assert engine.calculate_entropy(events) is None


def test_calculate_entropy_reads_sandbox_files(
    engine, monkeypatch, tmp_path
):
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)

    sample_file = sandbox / "sample.txt"
    sample_file.write_text("sample content")

    monkeypatch.setattr(detection_module, "BASE_DIR", tmp_path)
    monkeypatch.setattr(
        detection_module,
        "calculate_file_entropy",
        lambda path: 7.5,
    )

    events = [
        make_event("modified", str(sample_file))
    ]

    assert engine.calculate_entropy(events) == 7.5


def test_calculate_entropy_ignores_unrelated_event_types(
    engine, monkeypatch, tmp_path
):
    monkeypatch.setattr(detection_module, "BASE_DIR", tmp_path)

    events = [
        make_event("deleted", str(tmp_path / "deleted.txt"))
    ]

    assert engine.calculate_entropy(events) is None


def test_analyze_with_no_events(engine, monkeypatch):
    monkeypatch.setattr(engine, "get_recent_events", lambda: [])
    monkeypatch.setattr(engine, "calculate_entropy", lambda events: None)

    result = engine.analyze()

    assert result["total_events"] == 0
    assert result["files_modified_per_minute"] == 0
    assert result["average_entropy"] is None
    assert all(value is False for value in result["signals"].values())


def test_analyze_detects_mass_rename_and_extension_changes(
    engine, monkeypatch
):
    events = []

    for number in range(6):
        old_path = f"data/sandbox/file_{number}.txt"
        new_path = f"data/sandbox/file_{number}.locked"

        events.append(
            make_event(
                "renamed/moved",
                new_path,
                previous_path=old_path,
            )
        )

    monkeypatch.setattr(engine, "get_recent_events", lambda: events)
    monkeypatch.setattr(engine, "calculate_entropy", lambda events: None)

    result = engine.analyze()

    assert result["rename_count"] == 6
    assert result["extension_change_count"] == 6
    assert result["signals"]["mass_rename"] is True
    assert result["signals"]["extension_changes"] is True


def test_analyze_detects_rapid_modification(engine, monkeypatch):
    events = [
        make_event(
            "modified",
            f"data/sandbox/file_{number}.txt",
        )
        for number in range(10)
    ]

    monkeypatch.setattr(engine, "get_recent_events", lambda: events)
    monkeypatch.setattr(engine, "calculate_entropy", lambda events: None)

    result = engine.analyze()

    assert result["files_modified_per_minute"] == 10
    assert result["signals"]["rapid_modification"] is True


def test_analyze_detects_high_entropy(engine, monkeypatch):
    events = [
        make_event("modified", "data/sandbox/sample.bin")
    ]

    monkeypatch.setattr(engine, "get_recent_events", lambda: events)
    monkeypatch.setattr(engine, "calculate_entropy", lambda events: 7.5)

    result = engine.analyze()

    assert result["average_entropy"] == 7.5
    assert result["signals"]["high_entropy"] is True


def test_analyze_ignores_unchanged_extensions(engine, monkeypatch):
    events = [
        make_event(
            "renamed/moved",
            "data/sandbox/new_name.txt",
            previous_path="data/sandbox/old_name.txt",
        )
    ]

    monkeypatch.setattr(engine, "get_recent_events", lambda: events)
    monkeypatch.setattr(engine, "calculate_entropy", lambda events: None)

    result = engine.analyze()

    assert result["rename_count"] == 1
    assert result["extension_change_count"] == 0
    assert result["signals"]["extension_changes"] is False


def test_display_results(engine, capsys):
    results = {
        "window_seconds": 60,
        "total_events": 0,
        "files_modified_per_minute": 0,
        "rename_count": 0,
        "extension_change_count": 0,
        "average_entropy": None,
        "signals": {
            "rapid_modification": False,
            "mass_rename": False,
            "extension_changes": False,
            "high_entropy": False,
        },
    }

    engine.display_results(results)
    output = capsys.readouterr().out

    assert "RDRS DETECTION ANALYSIS" in output
    assert "Total events: 0" in output
    assert "rapid_modification: NORMAL" in output
