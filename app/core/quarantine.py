import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import BASE_DIR

SANDBOX_DIR = (BASE_DIR / "data" / "sandbox").resolve()
QUARANTINE_DIR = (BASE_DIR / "data" / "quarantine").resolve()

def calculate_file_hash(file_path):
    """Calculate SHA-256 hash of a file."""
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()

def quarantine_file(file_path):
    """
    Copy a suspicious sandbox file into quarantine.
    Never modifies or deletes the original.
    """

    source = Path(file_path).resolve()

    # Only allow files inside the disposable sandbox.
    if not source.is_relative_to(SANDBOX_DIR):
        print(f"QUARANTINE BLOCKED: Outside sandbox: {source}")
        return None

    if not source.is_file():
        print(f"QUARANTINE SKIPPED: File not found: {source}")
        return None

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    try:
        file_hash = calculate_file_hash(source)

        timestamp = datetime.now(timezone.utc).strftime(
            "%Y%m%d_%H%M%S_%f"
        )

        destination_name = (
            f"{timestamp}_{file_hash[:12]}_{source.name}"
        )

        destination = QUARANTINE_DIR / destination_name

        shutil.copy2(source, destination)

        copied_hash = calculate_file_hash(destination)

        if copied_hash != file_hash:
            destination.unlink(missing_ok=True)
            print("QUARANTINE ERROR: Hash verification failed.")
            return None

        print(f"QUARANTINED: {source.name}")
        print(f"Evidence copy: {destination}")
        print(f"SHA-256: {file_hash}")

        return {
            "original_path": str(source),
            "quarantine_path": str(destination),
            "sha256": file_hash,
            "status": "quarantined"
        }

    except OSError as error:
        print(f"QUARANTINE ERROR: {error}")
        return None
    