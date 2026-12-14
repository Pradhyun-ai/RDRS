import csv
import json

import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Incident, Event
from app.reports import report_generator


@pytest.fixture
def db():
    """Create an isolated in-memory SQLite database."""

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    session = TestingSession()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def incident_record(db, tmp_path):
    """Create a sample incident in the temporary database."""

    affected_file = tmp_path / "sandbox" / "sample.txt"

    incident = Incident(
        incident_type="Ransomware-like Activity",
        threat_score=75,
        threat_level="Critical",
        affected_files=json.dumps([str(affected_file)]),
        suspect_process="Not identified",
        description="Test incident",
        status="open"
    )

    db.add(incident)
    db.flush()

    return incident


def test_build_report_matches_current_file_path(
    db, incident_record, tmp_path
):
    affected_file = tmp_path / "sandbox" / "sample.txt"

    event = Event(
        event_type="modified",
        file_path=str(affected_file),
        previous_path=None,
        extension=".txt"
    )

    db.add(event)
    db.flush()

    report = report_generator.build_incident_report(
        db, incident_record.id
    )

    assert report["incident_id"] == incident_record.id
    assert report["threat_level"] == "Critical"
    assert report["timeline_event_count"] == 1
    assert report["timeline_status"] == "Matching event records found."
    assert report["timeline"][0]["event_type"] == "modified"


def test_build_report_matches_previous_file_path(
    db, incident_record, tmp_path
):
    old_file = tmp_path / "sandbox" / "sample.txt"
    new_file = tmp_path / "sandbox" / "renamed.txt"

    event = Event(
        event_type="renamed/moved",
        file_path=str(new_file),
        previous_path=str(old_file),
        extension=".txt"
    )

    db.add(event)
    db.flush()

    report = report_generator.build_incident_report(
        db, incident_record.id
    )

    assert report["timeline_event_count"] == 1
    assert report["timeline"][0]["previous_path"] == str(old_file)


def test_build_report_with_no_matching_events(
    db, incident_record
):
    report = report_generator.build_incident_report(
        db, incident_record.id
    )

    assert report["timeline"] == []
    assert report["timeline_event_count"] == 0
    assert (
        report["timeline_status"]
        == "No matching event records were found for the affected files."
    )


def test_missing_incident_returns_value_error(db):
    with pytest.raises(ValueError, match="Incident 999999 was not found"):
        report_generator.build_incident_report(db, 999999)


def test_generate_json_report(
    db, incident_record, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        report_generator,
        "REPORTS_DIR",
        tmp_path
    )

    report = report_generator.build_incident_report(
        db, incident_record.id
    )

    report_path = report_generator.generate_json_report(report)

    assert report_path.exists()
    assert report_path.suffix == ".json"

    with open(report_path, encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report["incident_id"] == incident_record.id
    assert saved_report["threat_level"] == "Critical"


def test_generate_csv_report(
    db, incident_record, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        report_generator,
        "REPORTS_DIR",
        tmp_path
    )

    report = report_generator.build_incident_report(
        db, incident_record.id
    )

    report_path = report_generator.generate_csv_report(report)

    assert report_path.exists()
    assert report_path.suffix == ".csv"

    with open(report_path, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    record_types = [row["record_type"] for row in rows]

    assert "incident_summary" in record_types
    assert "affected_file" in record_types
    assert "recommendation" in record_types
