import json
import yaml

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import select

from app.api.schemas import (
    HealthResponse,
    StatusResponse,
    ScanResponse,
    SettingsRequest,
    SettingsResponse
)

from app.core.config import config, BASE_DIR
from app.database.database import SessionLocal
from app.database.models import (
    Alert,
    Event,
    Score,
    Process,
    FileAnalysis,
    Incident
)
from app.detectors.detection_engine import DetectionEngine
from app.detectors.threat_scoring import ThreatScoringEngine
from app.reports.report_generator import (
    build_incident_report,
    generate_json_report,
    generate_csv_report
)


router = APIRouter()


# --------------------------------------------------
# GET /health
# --------------------------------------------------

@router.get("/health", response_model=HealthResponse)
def health_check():
    return {
        "status": "healthy",
        "application": "RDRS"
    }


# --------------------------------------------------
# GET /status
# --------------------------------------------------

@router.get("/status", response_model=StatusResponse)
def get_status():

    detection_engine = DetectionEngine()
    scoring_engine = ThreatScoringEngine()

    detection_results = detection_engine.analyze()
    scoring_results = scoring_engine.calculate_score(
        detection_results
    )

    return {
        "threat_score": scoring_results["score"],
        "threat_level": scoring_results["threat_level"],
        "triggered_signals": scoring_results["triggered_signals"],
        "monitoring_window_seconds": detection_results["window_seconds"]
    }


# --------------------------------------------------
# GET /alerts
# --------------------------------------------------

@router.get("/alerts")
def get_alerts(limit: int = Query(default=100, ge=1, le=500)):

    with SessionLocal() as db:

        alerts = db.scalars(
            select(Alert)
            .order_by(Alert.id.desc())
            .limit(limit)
        ).all()

        return [
            {
                "id": alert.id,
                "alert_type": alert.alert_type,
                "message": alert.message,
                "severity": alert.severity,
                "file_path": alert.file_path,
                "acknowledged": alert.acknowledged,
                "timestamp": (
                    alert.timestamp.isoformat()
                    if alert.timestamp else None
                )
            }
            for alert in alerts
        ]


# --------------------------------------------------
# GET /events
# --------------------------------------------------

@router.get("/events")
def get_events(limit: int = Query(default=100, ge=1, le=500)):

    with SessionLocal() as db:

        events = db.scalars(
            select(Event)
            .order_by(Event.id.desc())
            .limit(limit)
        ).all()

        return [
            {
                "id": event.id,
                "event_type": event.event_type,
                "file_path": event.file_path,
                "previous_path": event.previous_path,
                "extension": event.extension,
                "timestamp": (
                    event.timestamp.isoformat()
                    if event.timestamp else None
                )
            }
            for event in events
        ]


# --------------------------------------------------
# GET /reports
# --------------------------------------------------

@router.get("/reports")
def get_reports():

    reports_directory = BASE_DIR / "app" / "reports"

    if not reports_directory.exists():
        return {"reports": []}

    report_files = [
        {
            "filename": file.name,
            "size_bytes": file.stat().st_size,
            "format": file.suffix.lower().lstrip(".")
        }
        for file in reports_directory.iterdir()
        if file.is_file()
    ]

    return {"reports": report_files}


# --------------------------------------------------
# GET /reports/{incident_id}/json
# --------------------------------------------------

@router.get("/reports/{incident_id}/json")
def download_json_report(incident_id: int):

    try:
        with SessionLocal() as db:
            report = build_incident_report(db, incident_id)
            report_path = generate_json_report(report)

        return FileResponse(
            path=str(report_path),
            media_type="application/json",
            filename=report_path.name
        )

    except ValueError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error)
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"JSON report generation failed: {error}"
        )


# --------------------------------------------------
# GET /reports/{incident_id}/csv
# --------------------------------------------------

@router.get("/reports/{incident_id}/csv")
def download_csv_report(incident_id: int):

    try:
        with SessionLocal() as db:
            report = build_incident_report(db, incident_id)
            report_path = generate_csv_report(report)

        return FileResponse(
            path=str(report_path),
            media_type="text/csv",
            filename=report_path.name
        )

    except ValueError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error)
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"CSV report generation failed: {error}"
        )


# --------------------------------------------------
# POST /scan
# --------------------------------------------------

@router.post("/scan", response_model=ScanResponse)
def run_scan():

    try:
        detection_engine = DetectionEngine()
        scoring_engine = ThreatScoringEngine()

        detection_results = detection_engine.analyze()

        scoring_results = scoring_engine.calculate_score(
            detection_results
        )

        # Save the scan result to the score history.
        with SessionLocal() as db:

            score_record = Score(
                score=scoring_results["score"],
                threat_level=scoring_results["threat_level"],
                triggered_signals=json.dumps(
                    scoring_results["triggered_signals"]
                )
            )

            db.add(score_record)
            db.commit()

        return {
            "score": scoring_results["score"],
            "threat_level": scoring_results["threat_level"],
            "triggered_signals": scoring_results["triggered_signals"],
            "message": "RDRS scan completed successfully."
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Scan failed: {str(error)}"
        )


# --------------------------------------------------
# POST /settings
# --------------------------------------------------

@router.post("/settings", response_model=SettingsResponse)
def update_settings(settings: SettingsRequest):

    updates = settings.model_dump(exclude_none=True)

    if not updates:
        raise HTTPException(
            status_code=400,
            detail="No settings were provided."
        )

    try:
        # Update the in-memory configuration.
        config.setdefault("detection", {})
        config["detection"].update(updates)

        # Persist the updated configuration.
        config_path = BASE_DIR / "config.yaml"

        with open(config_path, "w") as file:
            yaml.safe_dump(
                config,
                file,
                sort_keys=False
            )

        return {
            "message": "Settings updated successfully.",
            "updated_settings": updates
        }

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not save settings: {str(error)}"
        )
    

@router.get("/processes")
def get_processes(limit: int = Query(default=30, ge=1, le=200)):
    with SessionLocal() as db:
        processes = db.scalars(
            select(Process)
            .order_by(Process.id.desc())
            .limit(limit)
        ).all()

        return [
            {
                "id": process.id,
                "process_id": process.process_id,
                "process_name": process.process_name,
                "cpu_percent": process.cpu_percent,
                "memory_percent": process.memory_percent,
                "disk_write_bytes": process.disk_write_bytes,
                "timestamp": (
                    process.timestamp.isoformat()
                    if process.timestamp else None
                )
            }
            for process in processes
        ]


@router.get("/top-files")
def get_top_modified_files(limit: int = Query(default=10, ge=1, le=50)):
    from collections import Counter

    with SessionLocal() as db:
        events = db.scalars(
            select(Event)
            .where(Event.event_type == "modified")
            .order_by(Event.id.desc())
            .limit(1000)
        ).all()

        file_counts = Counter(
            event.file_path
            for event in events
            if event.file_path
        )

        return [
            {
                "file_path": file_path,
                "modification_count": count
            }
            for file_path, count in file_counts.most_common(limit)
        ]
# --------------------------------------------------
# GET /entropy
# --------------------------------------------------

@router.get("/entropy")
def get_entropy_history(
    limit: int = Query(default=50, ge=1, le=500)
):
    with SessionLocal() as db:
        records = db.scalars(
            select(FileAnalysis)
            .order_by(FileAnalysis.id.desc())
            .limit(limit)
        ).all()

        # Reverse so the chart displays oldest to newest.
        records.reverse()

        return [
            {
                "id": record.id,
                "file_path": record.file_path,
                "entropy": record.entropy,
                "timestamp": (
                    record.timestamp.isoformat()
                    if record.timestamp else None
                )
            }
            for record in records
        ]