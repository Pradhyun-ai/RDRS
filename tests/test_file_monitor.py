from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import app.detectors.file_monitor as monitor


class FakeSession:
    def __init__(self):
        self.records = []
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def add(self, record):
        self.records.append(record)

    def commit(self):
        self.committed = True


def test_file_event_creation():
    timestamp = datetime.now(timezone.utc)

    event = monitor.FileEvent(
        event_type="renamed/moved",
        file_path="/sandbox/new.txt",
        timestamp=timestamp,
        extension=".txt",
        previous_path="/sandbox/old.txt"
    )

    assert event.event_type == "renamed/moved"
    assert event.file_path == "/sandbox/new.txt"
    assert event.previous_path == "/sandbox/old.txt"
    assert event.extension == ".txt"
    assert event.timestamp == timestamp


def test_save_event_adds_database_record(monkeypatch):
    fake_db = FakeSession()
    monkeypatch.setattr(monitor, "SessionLocal", lambda: fake_db)

    handler = monitor.RDRSEventHandler()

    event = monitor.FileEvent(
        event_type="created",
        file_path="/sandbox/test.txt",
        timestamp=datetime.now(timezone.utc),
        extension=".txt"
    )

    handler.save_event(event)

    assert len(fake_db.records) == 1

    record = fake_db.records[0]

    assert record.event_type == "created"
    assert record.file_path == "/sandbox/test.txt"
    assert record.extension == ".txt"
    assert record.previous_path is None
    assert fake_db.committed


def test_get_affected_files_returns_sorted_unique_paths():
    handler = monitor.RDRSEventHandler()

    handler.detection_engine.get_recent_events = lambda: [
        {
            "event_type": "created",
            "file_path": "data/sandbox/a.txt",
            "previous_path": None
        },
        {
            "event_type": "renamed/moved",
            "file_path": "data/sandbox/b.txt",
            "previous_path": "data/sandbox/a.txt"
        },
        {
            "event_type": "deleted",
            "file_path": "data/sandbox/c.txt",
            "previous_path": None
        },
        {
            "event_type": "process",
            "file_path": "ignored",
            "previous_path": None
        }
    ]

    result = handler.get_affected_files({})

    assert result == [
        "data/sandbox/a.txt",
        "data/sandbox/b.txt",
        "data/sandbox/c.txt"
    ]


def test_save_entropy_analysis_records_sandbox_file(tmp_path, monkeypatch):
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)

    test_file = sandbox / "entropy_test.txt"
    test_file.write_text("Safe test content")

    fake_db = FakeSession()

    monkeypatch.setattr(monitor, "BASE_DIR", tmp_path)
    monkeypatch.setattr(monitor, "SessionLocal", lambda: fake_db)
    monkeypatch.setattr(
        monitor,
        "calculate_file_entropy",
        lambda path: 4.25
    )

    handler = monitor.RDRSEventHandler()
    handler.save_entropy_analysis(str(test_file))

    assert len(fake_db.records) == 1

    record = fake_db.records[0]

    assert record.file_path == str(test_file.resolve())
    assert record.entropy == 4.25
    assert fake_db.committed


def test_save_entropy_analysis_ignores_outside_file(tmp_path, monkeypatch):
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("Outside sandbox")

    fake_db = FakeSession()

    monkeypatch.setattr(monitor, "BASE_DIR", tmp_path)
    monkeypatch.setattr(monitor, "SessionLocal", lambda: fake_db)

    handler = monitor.RDRSEventHandler()
    handler.save_entropy_analysis(str(outside_file))

    assert fake_db.records == []
    assert not fake_db.committed


def test_save_entropy_analysis_ignores_missing_file(tmp_path, monkeypatch):
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)

    missing_file = sandbox / "missing.txt"
    fake_db = FakeSession()

    monkeypatch.setattr(monitor, "BASE_DIR", tmp_path)
    monkeypatch.setattr(monitor, "SessionLocal", lambda: fake_db)

    handler = monitor.RDRSEventHandler()
    handler.save_entropy_analysis(str(missing_file))

    assert fake_db.records == []
    assert not fake_db.committed


def test_process_event_stops_if_event_save_fails(monkeypatch):
    handler = monitor.RDRSEventHandler()

    def fail_save(event):
        raise RuntimeError("Database unavailable")

    monkeypatch.setattr(handler, "save_event", fail_save)

    entropy_calls = []
    monkeypatch.setattr(
        handler,
        "save_entropy_analysis",
        lambda path: entropy_calls.append(path)
    )

    handler.process_event("created", "/sandbox/test.txt")

    assert handler.event_count == 1
    assert entropy_calls == []


@pytest.mark.parametrize(
    "event_type,method_name",
    [
        ("created", "on_created"),
        ("modified", "on_modified"),
        ("renamed/moved", "on_moved"),
        ("deleted", "on_deleted")
    ]
)
def test_file_event_handlers_process_files(
    monkeypatch, event_type, method_name
):
    handler = monitor.RDRSEventHandler()
    captured = []

    monkeypatch.setattr(
        handler,
        "process_event",
        lambda *args, **kwargs: captured.append((args, kwargs))
    )

    event = SimpleNamespace(
        is_directory=False,
        src_path="/sandbox/old.txt",
        dest_path="/sandbox/new.txt"
    )

    getattr(handler, method_name)(event)

    assert len(captured) == 1

    args, kwargs = captured[0]
    assert args[0] == event_type

    if event_type == "renamed/moved":
        assert args[1] == "/sandbox/new.txt"
        assert kwargs["previous_path"] == "/sandbox/old.txt"
    else:
        assert args[1] == "/sandbox/old.txt"


@pytest.mark.parametrize(
    "method_name",
    ["on_created", "on_modified", "on_moved", "on_deleted"]
)
def test_file_event_handlers_ignore_directories(monkeypatch, method_name):
    handler = monitor.RDRSEventHandler()
    captured = []

    monkeypatch.setattr(
        handler,
        "process_event",
        lambda *args, **kwargs: captured.append(args)
    )

    event = SimpleNamespace(
        is_directory=True,
        src_path="/sandbox/folder",
        dest_path="/sandbox/new_folder"
    )

    getattr(handler, method_name)(event)

    assert captured == []


def test_process_event_runs_detection_and_scoring(monkeypatch):
    handler = monitor.RDRSEventHandler()
    calls = []

    monkeypatch.setattr(handler, "save_event", lambda event: calls.append("save"))
    monkeypatch.setattr(handler, "save_entropy_analysis", lambda path: calls.append("entropy"))

    detection_results = {"signals": ["mass_rename"]}
    scoring_results = {
        "score": 55,
        "threat_level": "Warning",
        "triggered_signals": ["mass_rename"]
    }

    monkeypatch.setattr(
        handler.detection_engine,
        "analyze",
        lambda: calls.append("analyze") or detection_results
    )
    monkeypatch.setattr(
        handler.detection_engine,
        "display_results",
        lambda result: calls.append("display_detection")
    )
    monkeypatch.setattr(
        handler.scoring_engine,
        "calculate_score",
        lambda result: calls.append("score") or scoring_results
    )
    monkeypatch.setattr(
        handler.scoring_engine,
        "display_score",
        lambda result: calls.append("display_score")
    )
    monkeypatch.setattr(
        handler,
        "save_score_and_response",
        lambda detection, scoring: calls.append("response")
    )

    handler.process_event("created", "/sandbox/test.txt")

    assert handler.event_count == 1
    assert calls == [
        "save",
        "entropy",
        "analyze",
        "display_detection",
        "score",
        "display_score",
        "response"
    ]


def test_process_event_handles_detection_error(monkeypatch):
    handler = monitor.RDRSEventHandler()

    monkeypatch.setattr(handler, "save_event", lambda event: None)
    monkeypatch.setattr(handler, "save_entropy_analysis", lambda path: None)

    def fail_detection():
        raise RuntimeError("Detection failed")

    monkeypatch.setattr(
        handler.detection_engine,
        "analyze",
        fail_detection
    )

    response_calls = []

    monkeypatch.setattr(
        handler,
        "save_score_and_response",
        lambda *args: response_calls.append(args)
    )

    handler.process_event("modified", "/sandbox/test.txt")

    assert handler.event_count == 1
    assert response_calls == []


# ---------------------------------------------------------
# Phase 5 response tests: alerts, incidents, and quarantine
# ---------------------------------------------------------

import json

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Score, Alert, Incident


@pytest.fixture
def response_db(monkeypatch):
    """Provide an isolated in-memory database for response tests."""

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    monkeypatch.setattr(
        monitor,
        "SessionLocal",
        TestingSessionLocal
    )

    try:
        yield TestingSessionLocal
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def configure_affected_files(handler, monkeypatch, paths=None):
    if paths is None:
        paths = ["data/sandbox/sample.txt"]

    monkeypatch.setattr(
        handler,
        "get_affected_files",
        lambda detection_results: paths
    )


def read_response_records(session_factory):
    with session_factory() as db:
        scores = db.scalars(select(Score)).all()
        alerts = db.scalars(select(Alert)).all()
        incidents = db.scalars(select(Incident)).all()

        return scores, alerts, incidents


def test_warning_response_creates_score_and_alert(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    configure_affected_files(handler, monkeypatch)

    monkeypatch.setattr(
        monitor,
        "quarantine_file",
        lambda path: pytest.fail("Warning must not quarantine files")
    )

    handler.save_score_and_response(
        {},
        {
            "score": 55,
            "threat_level": "Warning",
            "triggered_signals": ["mass_rename"]
        }
    )

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 1
    assert scores[0].score == 55
    assert scores[0].threat_level == "Warning"

    assert len(alerts) == 1
    assert alerts[0].alert_type == "WARNING_THREAT"
    assert alerts[0].severity == "Warning"
    assert alerts[0].file_path == "data/sandbox/sample.txt"

    assert incidents == []


def test_warning_response_updates_existing_unacknowledged_alert(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    configure_affected_files(
        handler,
        monkeypatch,
        ["data/sandbox/updated.txt"]
    )

    handler.save_score_and_response(
        {},
        {
            "score": 50,
            "threat_level": "Warning",
            "triggered_signals": ["mass_rename"]
        }
    )

    handler.save_score_and_response(
        {},
        {
            "score": 60,
            "threat_level": "Warning",
            "triggered_signals": ["extension_changes"]
        }
    )

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 2
    assert len(alerts) == 1
    assert alerts[0].file_path == "data/sandbox/updated.txt"
    assert "60/100" in alerts[0].message
    assert "extension_changes" in alerts[0].message
    assert incidents == []


def test_warning_response_does_not_reuse_acknowledged_alert(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    configure_affected_files(handler, monkeypatch)

    handler.save_score_and_response(
        {},
        {
            "score": 50,
            "threat_level": "Warning",
            "triggered_signals": ["mass_rename"]
        }
    )

    with response_db() as db:
        alert = db.scalars(select(Alert)).first()
        alert.acknowledged = True
        db.commit()

    handler.save_score_and_response(
        {},
        {
            "score": 55,
            "threat_level": "Warning",
            "triggered_signals": ["extension_changes"]
        }
    )

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 2
    assert len(alerts) == 2
    assert sum(alert.acknowledged for alert in alerts) == 1
    assert sum(
        alert.alert_type == "WARNING_THREAT"
        for alert in alerts
    ) == 2
    assert incidents == []


def test_critical_response_creates_incident_alert_and_quarantines(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    affected = [
        "data/sandbox/one.txt",
        "data/sandbox/two.txt"
    ]
    configure_affected_files(handler, monkeypatch, affected)

    quarantined = []

    def fake_quarantine(path):
        quarantined.append(path)
        return {"original_path": path, "status": "copied"}

    monkeypatch.setattr(
        monitor,
        "quarantine_file",
        fake_quarantine
    )

    handler.save_score_and_response(
        {},
        {
            "score": 85,
            "threat_level": "Critical",
            "triggered_signals": [
                "rapid_encryption",
                "mass_rename"
            ]
        }
    )

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 1
    assert scores[0].score == 85
    assert scores[0].threat_level == "Critical"

    assert len(alerts) == 1
    assert alerts[0].alert_type == "CRITICAL_THREAT"
    assert alerts[0].severity == "Critical"

    assert len(incidents) == 1
    assert incidents[0].incident_type == "Ransomware-like Activity"
    assert incidents[0].threat_score == 85
    assert incidents[0].threat_level == "Critical"
    assert incidents[0].status == "open"
    assert json.loads(incidents[0].affected_files) == affected

    assert quarantined == affected


def test_critical_response_updates_existing_incident_and_alert(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    configure_affected_files(
        handler,
        monkeypatch,
        ["data/sandbox/latest.txt"]
    )

    quarantined = []
    monkeypatch.setattr(
        monitor,
        "quarantine_file",
        lambda path: quarantined.append(path) or {"status": "copied"}
    )

    first_result = {
        "score": 75,
        "threat_level": "Critical",
        "triggered_signals": ["rapid_encryption"]
    }

    second_result = {
        "score": 90,
        "threat_level": "Critical",
        "triggered_signals": ["rapid_encryption", "mass_rename"]
    }

    handler.save_score_and_response({}, first_result)
    handler.save_score_and_response({}, second_result)

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 2
    assert len(alerts) == 1
    assert len(incidents) == 1

    assert incidents[0].threat_score == 90
    assert incidents[0].status == "open"
    assert json.loads(incidents[0].affected_files) == [
        "data/sandbox/latest.txt"
    ]

    assert "90/100" in alerts[0].message
    assert quarantined == [
        "data/sandbox/latest.txt",
        "data/sandbox/latest.txt"
    ]


def test_normal_response_saves_score_without_alert_or_incident(
    response_db, monkeypatch
):
    handler = monitor.RDRSEventHandler()
    configure_affected_files(handler, monkeypatch)

    monkeypatch.setattr(
        monitor,
        "quarantine_file",
        lambda path: pytest.fail("Normal response must not quarantine files")
    )

    handler.save_score_and_response(
        {},
        {
            "score": 20,
            "threat_level": "Normal",
            "triggered_signals": []
        }
    )

    scores, alerts, incidents = read_response_records(response_db)

    assert len(scores) == 1
    assert scores[0].score == 20
    assert scores[0].threat_level == "Normal"
    assert alerts == []
    assert incidents == []
