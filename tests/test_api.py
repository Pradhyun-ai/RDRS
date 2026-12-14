import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import (
    Base,
    Alert,
    Event,
    Incident,
    Process,
    FileAnalysis,
)
from app.api import routes
from app.api.server import app


@pytest.fixture
def client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    monkeypatch.setattr(routes, "SessionLocal", TestingSessionLocal)

    with TestingSessionLocal() as db:
        db.add(
            Alert(
                alert_type="TEST_ALERT",
                message="Test alert",
                severity="Warning",
                file_path="data/sandbox/test.txt",
            )
        )

        db.add(
            Event(
                event_type="modified",
                file_path="data/sandbox/test.txt",
                extension=".txt",
            )
        )

        db.commit()

    with TestClient(app) as test_client:
        yield test_client

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["application"] == "RDRS"


def test_alerts_endpoint(client):
    response = client.get("/alerts")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["alert_type"] == "TEST_ALERT"


def test_events_endpoint(client):
    response = client.get("/events")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["event_type"] == "modified"


def test_alert_limit_validation(client):
    response = client.get("/alerts?limit=0")

    assert response.status_code == 422


def test_events_limit_validation(client):
    response = client.get("/events?limit=501")

    assert response.status_code == 422


def test_missing_json_report_returns_404(client):
    response = client.get("/reports/999999/json")

    assert response.status_code == 404


def test_missing_csv_report_returns_404(client):
    response = client.get("/reports/999999/csv")

    assert response.status_code == 404


def test_settings_rejects_empty_request(client):
    response = client.post("/settings", json={})

    assert response.status_code == 400


def test_status_endpoint(client, monkeypatch):
    class FakeDetectionEngine:
        def analyze(self):
            return {"window_seconds": 60}

    class FakeScoringEngine:
        def calculate_score(self, results):
            return {
                "score": 0,
                "threat_level": "Normal",
                "triggered_signals": [],
            }

    monkeypatch.setattr(routes, "DetectionEngine", FakeDetectionEngine)
    monkeypatch.setattr(routes, "ThreatScoringEngine", FakeScoringEngine)

    response = client.get("/status")

    assert response.status_code == 200
    assert response.json()["threat_level"] == "Normal"
    assert response.json()["monitoring_window_seconds"] == 60


def test_scan_endpoint(client, monkeypatch):
    class FakeDetectionEngine:
        def analyze(self):
            return {"window_seconds": 60}

    class FakeScoringEngine:
        def calculate_score(self, results):
            return {
                "score": 25,
                "threat_level": "Normal",
                "triggered_signals": ["high_entropy"],
            }

    monkeypatch.setattr(routes, "DetectionEngine", FakeDetectionEngine)
    monkeypatch.setattr(routes, "ThreatScoringEngine", FakeScoringEngine)

    response = client.post("/scan")

    assert response.status_code == 200
    assert response.json()["score"] == 25
    assert response.json()["threat_level"] == "Normal"

def test_processes_endpoint(client, routes=None):
    response = client.get("/processes")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_top_files_endpoint(client):
    response = client.get("/top-files")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_entropy_endpoint(client):
    response = client.get("/entropy")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_processes_limit_validation(client):
    response = client.get("/processes?limit=0")

    assert response.status_code == 422


def test_top_files_limit_validation(client):
    response = client.get("/top-files?limit=100")

    assert response.status_code == 422


def test_entropy_limit_validation(client):
    response = client.get("/entropy?limit=501")

    assert response.status_code == 422


def test_reports_endpoint_lists_files(client, monkeypatch, tmp_path):
    reports_dir = tmp_path / "app" / "reports"
    reports_dir.mkdir(parents=True)

    (reports_dir / "sample.json").write_text(
        '{"test": true}',
        encoding="utf-8"
    )

    monkeypatch.setattr(
        routes,
        "BASE_DIR",
        tmp_path
    )

    response = client.get("/reports")

    assert response.status_code == 200
    assert any(
        item["filename"] == "sample.json"
        for item in response.json()["reports"]
    )


def test_reports_endpoint_when_directory_missing(
    client, monkeypatch, tmp_path
):
    monkeypatch.setattr(
        routes,
        "BASE_DIR",
        tmp_path
    )

    response = client.get("/reports")

    assert response.status_code == 200
    assert response.json() == {"reports": []}


def test_scan_endpoint_handles_detection_error(client, monkeypatch):

    class FailingDetectionEngine:
        def analyze(self):
            raise RuntimeError("Detection failed")

    monkeypatch.setattr(
        routes,
        "DetectionEngine",
        FailingDetectionEngine
    )

    response = client.post("/scan")

    assert response.status_code == 500
    assert "Scan failed" in response.json()["detail"]


def test_json_report_endpoint_handles_generation_error(
    client, monkeypatch
):
    def fail_report(incident_id):
        raise RuntimeError("Report generation failed")

    monkeypatch.setattr(
        routes,
        "build_incident_report",
        fail_report
    )

    response = client.get("/reports/1/json")

    assert response.status_code == 500
    assert "JSON report generation failed" in response.json()["detail"]


def test_csv_report_endpoint_handles_generation_error(
    client, monkeypatch
):
    def fail_report(incident_id):
        raise RuntimeError("Report generation failed")

    monkeypatch.setattr(
        routes,
        "build_incident_report",
        fail_report
    )

    response = client.get("/reports/1/csv")

    assert response.status_code == 500
    assert "CSV report generation failed" in response.json()["detail"]


def test_json_report_endpoint_success(client, monkeypatch, tmp_path):

    report_file = tmp_path / "incident_1.json"
    report_file.write_text('{"incident_id": 1}', encoding="utf-8")

    monkeypatch.setattr(
        routes,
        "build_incident_report",
        lambda db, incident_id: {"incident_id": incident_id}
    )

    monkeypatch.setattr(
        routes,
        "generate_json_report",
        lambda report: report_file
    )

    response = client.get("/reports/1/json")

    assert response.status_code == 200
    assert response.json()["incident_id"] == 1


def test_csv_report_endpoint_success(client, monkeypatch, tmp_path):

    report_file = tmp_path / "incident_1.csv"
    report_file.write_text(
        "record_type,incident_id\nincident_summary,1\n",
        encoding="utf-8"
    )

    monkeypatch.setattr(
        routes,
        "build_incident_report",
        lambda db, incident_id: {"incident_id": incident_id}
    )

    monkeypatch.setattr(
        routes,
        "generate_csv_report",
        lambda report: report_file
    )

    response = client.get("/reports/1/csv")

    assert response.status_code == 200
    assert "incident_summary" in response.text

def test_processes_endpoint_returns_database_records(client, monkeypatch):
    with routes.SessionLocal() as db:
        db.add(
            Process(
                process_id=1234,
                process_name="test_process",
                cpu_percent=12.5,
                memory_percent=4.5,
                disk_write_bytes=2048,
            )
        )
        db.commit()

    response = client.get("/processes")

    assert response.status_code == 200
    records = response.json()

    assert len(records) == 1
    assert records[0]["process_id"] == 1234
    assert records[0]["process_name"] == "test_process"


def test_top_files_endpoint_counts_modifications(client):
    with routes.SessionLocal() as db:
        db.add_all([
            Event(
                event_type="modified",
                file_path="data/sandbox/a.txt",
                extension=".txt",
            ),
            Event(
                event_type="modified",
                file_path="data/sandbox/a.txt",
                extension=".txt",
            ),
            Event(
                event_type="created",
                file_path="data/sandbox/b.txt",
                extension=".txt",
            ),
        ])
        db.commit()

    response = client.get("/top-files")

    assert response.status_code == 200
    records = response.json()

    file_counts = {
    record["file_path"]: record["modification_count"]
    for record in records
}

    assert file_counts["data/sandbox/a.txt"] == 2
    assert file_counts["data/sandbox/test.txt"] == 1
    assert "data/sandbox/b.txt" not in file_counts


def test_entropy_endpoint_returns_records_oldest_first(client):
    with routes.SessionLocal() as db:
        db.add_all([
            FileAnalysis(
                file_path="data/sandbox/first.txt",
                entropy=3.5,
            ),
            FileAnalysis(
                file_path="data/sandbox/second.txt",
                entropy=7.8,
            ),
        ])
        db.commit()

    response = client.get("/entropy")

    assert response.status_code == 200
    records = response.json()

    assert len(records) == 2
    assert records[0]["file_path"] == "data/sandbox/first.txt"
    assert records[1]["file_path"] == "data/sandbox/second.txt"
    assert records[0]["entropy"] == 3.5
    assert records[1]["entropy"] == 7.8    