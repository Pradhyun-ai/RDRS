
import csv
import json
from pathlib import Path

from sqlalchemy import select, or_

from app.database.models import Incident, Event


BASE_DIR = Path(__file__).resolve().parents[2]
REPORTS_DIR = BASE_DIR / "app" / "reports"

def normalize_file_path(file_path):
    """Normalize relative and absolute paths for comparison."""
    if not file_path:
        return None

    path = Path(file_path)

    if not path.is_absolute():
        path = BASE_DIR / path

    return str(path.resolve())


def parse_affected_files(value):
    """Convert the incident's stored affected-files JSON into a list."""
    if not value:
        return []

    try:
        result = json.loads(value)

        if isinstance(result, list):
            return [
                str(path)
                for path in result
                if path
            ]

    except (json.JSONDecodeError, TypeError):
        pass

    return []


def build_incident_report(db, incident_id):
    """Build a structured incident report from database records."""

    incident = db.get(Incident, incident_id)

    if incident is None:
        raise ValueError(
            f"Incident {incident_id} was not found."
        )

    affected_files = parse_affected_files(
        incident.affected_files
    )

    # Normalize affected file paths.
    normalized_paths = {
        normalize_file_path(path)
        for path in affected_files
    }

    # Retrieve all recorded events.
    all_events = db.scalars(
        select(Event).order_by(Event.timestamp.asc())
    ).all()

    matching_events = []

    for event in all_events:
        current_path = normalize_file_path(event.file_path)
        previous_path = normalize_file_path(event.previous_path)

        if (
            current_path in normalized_paths
            or previous_path in normalized_paths
        ):
            matching_events.append(event)

    # Build the incident timeline.
    timeline = [
        {
            "event_id": event.id,
            "event_type": event.event_type,
            "file_path": event.file_path,
            "previous_path": event.previous_path,
            "timestamp": (
                event.timestamp.isoformat()
                if event.timestamp else None
            )
        }
        for event in matching_events
    ]

    # Explicitly describe timeline availability.
    timeline_status = (
        "Matching event records found."
        if timeline
        else "No matching event records were found for the affected files."
    )

    recommendations = [
        "Review the affected files and verify their integrity.",
        "Inspect the copied evidence in the quarantine directory.",
        "Review relevant system and security logs.",
        "Verify the identity of the process responsible for the activity.",
        "Keep monitoring the sandbox for further suspicious file changes."
    ]

    return {
        "incident_id": incident.id,
        "incident_type": incident.incident_type,
        "timestamp": (
            incident.timestamp.isoformat()
            if incident.timestamp else None
        ),
        "status": incident.status,
        "description": incident.description,
        "threat_score": incident.threat_score,
        "threat_level": incident.threat_level,
        "suspect_process": incident.suspect_process or "Not identified",
        "affected_files": affected_files,
        "timeline_event_count": len(timeline),
        "timeline_status": timeline_status,
        "timeline": timeline,
        "recommendations": recommendations
    }


def generate_json_report(report):
    """Save an incident report in JSON format."""

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    file_path = (
        REPORTS_DIR /
        f"incident_{report['incident_id']}_report.json"
    )

    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return file_path


def generate_csv_report(report):
    """Save an incident report in CSV format."""

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    file_path = (
        REPORTS_DIR /
        f"incident_{report['incident_id']}_report.csv"
    )

    fieldnames = [
        "record_type",
        "incident_id",
        "incident_type",
        "incident_timestamp",
        "threat_score",
        "threat_level",
        "status",
        "suspect_process",
        "event_timestamp",
        "event_type",
        "file_path",
        "previous_path",
        "recommendation"
    ]

    with open(
        file_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        # Incident summary row.
        writer.writerow({
            "record_type": "incident_summary",
            "incident_id": report["incident_id"],
            "incident_type": report["incident_type"],
            "incident_timestamp": report["timestamp"],
            "threat_score": report["threat_score"],
            "threat_level": report["threat_level"],
            "status": report["status"],
            "suspect_process": report["suspect_process"]
        })

        # Timeline rows.
        for event in report["timeline"]:
            writer.writerow({
                "record_type": "timeline",
                "incident_id": report["incident_id"],
                "event_timestamp": event["timestamp"],
                "event_type": event["event_type"],
                "file_path": event["file_path"],
                "previous_path": event["previous_path"]
            })

        # Affected-file rows.
        for affected_file in report["affected_files"]:
            writer.writerow({
                "record_type": "affected_file",
                "incident_id": report["incident_id"],
                "file_path": affected_file
            })

        # Recommendation rows.
        for recommendation in report["recommendations"]:
            writer.writerow({
                "record_type": "recommendation",
                "incident_id": report["incident_id"],
                "recommendation": recommendation
            })

    return file_path
