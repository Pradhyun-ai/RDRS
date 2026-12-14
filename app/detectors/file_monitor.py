import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.detectors.detection_engine import DetectionEngine
from app.detectors.threat_scoring import ThreatScoringEngine
from app.core.config import config, BASE_DIR
from app.core.entropy import calculate_file_entropy
from app.core.quarantine import quarantine_file
from app.database.database import SessionLocal
from app.database.models import Event, Score, Alert, Incident, FileAnalysis


@dataclass
class FileEvent:
    event_type: str
    file_path: str
    timestamp: datetime
    extension: str
    previous_path: str = None


class RDRSEventHandler(FileSystemEventHandler):

    def __init__(self):
        self.event_count = 0
        self.detection_engine = DetectionEngine()
        self.scoring_engine = ThreatScoringEngine()

    def save_event(self, file_event):

        with SessionLocal() as db:
            record = Event(
                event_type=file_event.event_type,
                file_path=file_event.file_path,
                previous_path=file_event.previous_path,
                timestamp=file_event.timestamp,
                extension=file_event.extension
            )

            db.add(record)
            db.commit()

    def get_affected_files(self, detection_results):
        events = self.detection_engine.get_recent_events()

        affected_files = set()

        for event in events:
            if event["event_type"] in (
                "created",
                "modified",
                "renamed/moved",
                "deleted"
            ):
                if event["file_path"]:
                    affected_files.add(event["file_path"])

                if event["previous_path"]:
                    affected_files.add(event["previous_path"])

        return sorted(affected_files)

    
    def save_score_and_response(
        self,
        detection_results,
        scoring_results
    ):

        score = scoring_results["score"]
        threat_level = scoring_results["threat_level"]
        triggered_signals = scoring_results["triggered_signals"]

        affected_files = self.get_affected_files(detection_results)
        quarantined_files = []

        if threat_level == "Critical":

            print("\nSTARTING EVIDENCE QUARANTINE", flush=True)

            for file_path in affected_files:

                result = quarantine_file(file_path)

                if result:
                    quarantined_files.append(result)

            print(
                f"Quarantine completed. "
                f"Files copied: {len(quarantined_files)}",
                flush=True
            )
        affected_files_json = json.dumps(affected_files)

        suspect_process = "Not identified"

        with SessionLocal() as db:

            # Save every threat assessment for historical analysis.
            score_record = Score(
                score=score,
                threat_level=threat_level,
                triggered_signals=json.dumps(triggered_signals)
            )

            db.add(score_record)

            # Critical threat: create or update an open incident.
            if threat_level == "Critical":

                existing_incident = db.scalars(
                    select(Incident)
                    .where(Incident.status == "open")
                    .order_by(Incident.id.desc())
                ).first()

                if existing_incident:

                    existing_incident.threat_score = score
                    existing_incident.threat_level = threat_level
                    existing_incident.affected_files = affected_files_json
                    existing_incident.suspect_process = suspect_process
                    existing_incident.description = (
                        "Ongoing ransomware-like activity detected. "
                        f"Triggered signals: {', '.join(triggered_signals)}"
                    )

                    incident = existing_incident

                    print(
                        f"Existing incident updated: ID {incident.id}",
                        flush=True
                    )

                else:

                    incident = Incident(
                        incident_type="Ransomware-like Activity",
                        threat_score=score,
                        threat_level=threat_level,
                        affected_files=affected_files_json,
                        suspect_process=suspect_process,
                        description=(
                            "Critical threat detected by RDRS. "
                            f"Triggered signals: {', '.join(triggered_signals)}"
                        ),
                        status="open"
                    )

                    db.add(incident)
                    db.flush()

                    print(
                        f"NEW INCIDENT CREATED | ID: {incident.id}",
                        flush=True
                    )

                # Find an existing unacknowledged Critical alert.
                existing_alert = db.scalars(
                    select(Alert)
                    .where(
                        Alert.alert_type == "CRITICAL_THREAT",
                        Alert.acknowledged.is_(False)
                    )
                    .order_by(Alert.id.desc())
                ).first()

                if existing_alert:

                    existing_alert.message = (
                        "Critical ransomware-like activity detected. "
                        f"Threat score: {score}/100. "
                        f"Incident ID: {incident.id}"
                    )

                    existing_alert.severity = "Critical"
                    existing_alert.file_path = (
                        affected_files[0] if affected_files else None
                    )

                    print("Existing Critical alert updated.", flush=True)

                else:

                    alert = Alert(
                        alert_type="CRITICAL_THREAT",
                        message=(
                            "Critical ransomware-like activity detected. "
                            f"Threat score: {score}/100. "
                            f"Incident ID: {incident.id}"
                        ),
                        severity="Critical",
                        file_path=(
                            affected_files[0] if affected_files else None
                        )
                    )

                    db.add(alert)

                    print("CRITICAL ALERT GENERATED", flush=True)

            # Warning threat: create or update an unacknowledged alert.
            elif threat_level == "Warning":

                existing_alert = db.scalars(
                    select(Alert)
                    .where(
                        Alert.alert_type == "WARNING_THREAT",
                        Alert.acknowledged.is_(False)
                    )
                    .order_by(Alert.id.desc())
                ).first()

                warning_message = (
                    "Suspicious activity detected. "
                    f"Threat score: {score}/100. "
                    f"Triggered signals: {', '.join(triggered_signals)}"
                )

                if existing_alert:

                    existing_alert.message = warning_message
                    existing_alert.severity = "Warning"
                    existing_alert.file_path = (
                        affected_files[0] if affected_files else None
                    )

                    print("Existing Warning alert updated.", flush=True)

                else:

                    alert = Alert(
                        alert_type="WARNING_THREAT",
                        message=warning_message,
                        severity="Warning",
                        file_path=(
                            affected_files[0] if affected_files else None
                        )
                    )

                    db.add(alert)

                    print("WARNING ALERT GENERATED", flush=True)

            db.commit()

            print(
                f"Threat score saved: {score}/100 | {threat_level}",
                flush=True
            )

    def save_entropy_analysis(self, file_path):

        try:
            sandbox_root = (BASE_DIR / "data" / "sandbox").resolve()
            candidate = Path(file_path).resolve()

            # Only analyze files inside the sandbox.
            try:
                candidate.relative_to(sandbox_root)
            except ValueError:
                return

            if not candidate.is_file():
                return

            entropy_value = calculate_file_entropy(str(candidate))

            with SessionLocal() as db:
                record = FileAnalysis(
                    file_path=str(candidate),
                    entropy=entropy_value,
                    timestamp=datetime.now(timezone.utc)
                )

                db.add(record)
                db.commit()

            print(
                f"FILE ENTROPY | {candidate.name} | "
                f"{entropy_value:.4f}/8",
                flush=True
            )

        except Exception as error:
            print(
                f"Entropy recording error: {error}",
                flush=True
            )
            
    def process_event(self, event_type, file_path, previous_path=None):

        self.event_count += 1

        file_event = FileEvent(
            event_type=event_type,
            file_path=str(file_path),
            timestamp=datetime.now(timezone.utc),
            extension=Path(file_path).suffix,
            previous_path=str(previous_path) if previous_path else None
        )

        try:
            self.save_event(file_event)

        except Exception as error:
            print(f"Event database error: {error}", flush=True)
            return
        
        if event_type in ("created", "modified", "renamed/moved"):
            self.save_entropy_analysis(file_path)

        print(
            f"[{file_event.timestamp.isoformat(timespec='seconds')}] "
            f"{file_event.event_type.upper()} | "
            f"File: {file_event.file_path} | "
            f"Previous: {file_event.previous_path or 'N/A'} | "
            f"Extension: {file_event.extension or 'None'} | "
            f"Total events: {self.event_count}",
            flush=True
        )

        # Automatically detect, score, and respond to each event.
        try:

            detection_results = self.detection_engine.analyze()

            self.detection_engine.display_results(detection_results)

            scoring_results = self.scoring_engine.calculate_score(
                detection_results
            )

            self.scoring_engine.display_score(scoring_results)

            self.save_score_and_response(
                detection_results,
                scoring_results
            )

        except Exception as error:

            print(
                f"Automatic detection/response error: {error}",
                flush=True
            )

    def on_created(self, event):
        if not event.is_directory:
            self.process_event("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_event("modified", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.process_event(
                "renamed/moved",
                event.dest_path,
                previous_path=event.src_path
            )

    def on_deleted(self, event):
        if not event.is_directory:
            self.process_event("deleted", event.src_path)


def start_monitoring(stop_event=None):

    if stop_event is None:
        stop_event = threading.Event()

    observer = Observer()
    observer_started = False

    try:

        handler = RDRSEventHandler()

        for folder in config["monitoring"]["watch_folders"]:

            folder_path = (BASE_DIR / folder).resolve()
            folder_path.mkdir(parents=True, exist_ok=True)

            observer.schedule(
                handler,
                str(folder_path),
                recursive=config["monitoring"]["recursive"]
            )

            print(f"Watching: {folder_path}", flush=True)

        observer.start()
        observer_started = True

        print("RDRS file monitoring is running.", flush=True)

        while not stop_event.wait(1):
            pass

    finally:

        if observer_started:
            observer.stop()
            observer.join()

        print("File monitoring stopped.", flush=True)


if __name__ == "__main__":

    stop_event = threading.Event()

    try:
        start_monitoring(stop_event)

    except KeyboardInterrupt:
        stop_event.set()
