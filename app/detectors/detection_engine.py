
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.core.config import config, BASE_DIR
from app.core.entropy import calculate_file_entropy
from app.database.database import SessionLocal
from app.database.models import Event


class DetectionEngine:
    """
    Analyze recent file events using a sliding time window.
    """

    def __init__(self):

        detection_config = config["detection"]

        self.window_seconds = detection_config["window_seconds"]
        self.modified_threshold = detection_config[
            "modified_files_per_minute"
        ]
        self.rename_threshold = detection_config["rename_count"]
        self.extension_threshold = detection_config[
            "extension_change_count"
        ]
        self.entropy_threshold = detection_config[
            "high_entropy_threshold"
        ]

    def get_recent_events(self):
        """
        Retrieve events recorded within the configured time window.

        SQLite stores these timestamps without timezone information,
        so the comparison uses naive UTC timestamps.
        """

        cutoff_time = (
            datetime.now(timezone.utc)
            - timedelta(seconds=self.window_seconds)
        ).replace(tzinfo=None)

        with SessionLocal() as db:

            events = db.scalars(
                select(Event)
                .where(Event.timestamp >= cutoff_time)
                .order_by(Event.timestamp.asc())
            ).all()

            # Return detached data instead of database objects
            return [
                {
                    "event_type": event.event_type,
                    "file_path": event.file_path,
                    "previous_path": event.previous_path,
                    "timestamp": event.timestamp,
                    "extension": event.extension
                }
                for event in events
            ]

    
    
    def calculate_entropy(self, events):
        """
        Calculate average entropy of newly created, modified,
        or renamed files inside data/sandbox only.
        """

        sandbox_root = (BASE_DIR / "data" / "sandbox").resolve()

        file_paths = {
            event["file_path"]
            for event in events
            if event["event_type"] in (
                "created",
                "modified",
                "renamed/moved"
            )
        }

        entropy_values = []

        for file_path in file_paths:
            try:
                path = Path(file_path).resolve()

                # Only inspect files inside the disposable sandbox.
                if not path.is_relative_to(sandbox_root):
                    continue

                if path.is_file():
                    entropy = calculate_file_entropy(str(path))
                    entropy_values.append(entropy)

            except (OSError, PermissionError, ValueError):
                continue

        if not entropy_values:
            return None

        return sum(entropy_values) / len(entropy_values)


    def analyze(self):
        """
        Calculate behavioral signals and compare them
        against configured thresholds.
        """

        events = self.get_recent_events()

        # Signal 1: File modifications per minute
        modified_count = sum(
            1 for event in events
            if event["event_type"] == "modified"
        )

        files_modified_per_minute = (
            modified_count * 60 / self.window_seconds
        )

        # Signal 2: Rename or move count
        rename_events = [
            event for event in events
            if event["event_type"] == "renamed/moved"
        ]

        rename_count = len(rename_events)

        # Signal 3: Extension changes
        extension_change_count = 0

        for event in rename_events:

            previous_path = event["previous_path"]
            new_path = event["file_path"]

            if not previous_path:
                continue

            old_extension = Path(previous_path).suffix.lower()
            new_extension = Path(new_path).suffix.lower()

            if old_extension != new_extension:
                extension_change_count += 1

        # Signal 4: Average entropy
        average_entropy = self.calculate_entropy(events)

        # Compare measurements against thresholds
        signals = {
            "rapid_modification": (
                files_modified_per_minute >= self.modified_threshold
            ),
            "mass_rename": (
                rename_count >= self.rename_threshold
            ),
            "extension_changes": (
                extension_change_count >= self.extension_threshold
            ),
            "high_entropy": (
                average_entropy is not None
                and average_entropy >= self.entropy_threshold
            )
        }

        return {
            "window_seconds": self.window_seconds,
            "total_events": len(events),
            "files_modified_per_minute": round(
                files_modified_per_minute, 2
            ),
            "rename_count": rename_count,
            "extension_change_count": extension_change_count,
            "average_entropy": (
                round(average_entropy, 4)
                if average_entropy is not None
                else None
            ),
            "signals": signals
        }

    def display_results(self, results):
        """
        Display the detection engine results.
        """

        print("\n========== RDRS DETECTION ANALYSIS ==========")

        print(
            f"Analysis window: {results['window_seconds']} seconds"
        )

        print(f"Total events: {results['total_events']}")

        print(
            "Files modified per minute:",
            results["files_modified_per_minute"]
        )

        print("Rename count:", results["rename_count"])

        print(
            "Extension changes:",
            results["extension_change_count"]
        )

        print("Average entropy:", results["average_entropy"])

        print("\nDETECTION SIGNALS")

        for signal, triggered in results["signals"].items():

            status = "TRIGGERED" if triggered else "NORMAL"

            print(f"{signal}: {status}")

        print("=============================================\n")


def run_detection():

    engine = DetectionEngine()

    results = engine.analyze()

    engine.display_results(results)

    return results


if __name__ == "__main__":
    run_detection()
