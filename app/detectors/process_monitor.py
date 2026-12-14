
import argparse
import threading
from datetime import datetime, timezone

import psutil

from app.database.database import SessionLocal
from app.database.models import Process as ProcessModel


def get_process_details(process):

    details = {
        "process_id": process.pid,
        "process_name": None,
        "cpu_percent": None,
        "memory_percent": None,
        "disk_write_bytes": None,
        "executable_path": None,
        "parent_process_id": None,
        "parent_process_name": None,
    }

    try:
        with process.oneshot():

            try:
                details["process_name"] = process.name()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                details["cpu_percent"] = process.cpu_percent(interval=None)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                details["memory_percent"] = process.memory_percent()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                details["disk_write_bytes"] = (
                    process.io_counters().write_bytes
                )
            except (
                psutil.AccessDenied,
                psutil.NoSuchProcess,
                AttributeError,
                NotImplementedError,
                OSError
            ):
                pass

            try:
                details["executable_path"] = process.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                details["parent_process_id"] = process.ppid()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                parent = process.parent()

                if parent:
                    details["parent_process_name"] = parent.name()

            except (
                psutil.AccessDenied,
                psutil.NoSuchProcess,
                psutil.ZombieProcess
            ):
                pass

    except (
        psutil.NoSuchProcess,
        psutil.ZombieProcess,
        psutil.AccessDenied
    ):
        return None

    return details


def save_process_snapshot(details):

    if details is None:
        return False

    try:
        with SessionLocal() as db:

            record = ProcessModel(
                process_id=details["process_id"],
                process_name=details["process_name"],
                cpu_percent=details["cpu_percent"],
                memory_percent=details["memory_percent"],
                disk_write_bytes=details["disk_write_bytes"],
                executable_path=details["executable_path"],
                parent_process_id=details["parent_process_id"],
                parent_process_name=details["parent_process_name"],
                timestamp=datetime.now(timezone.utc)
            )

            db.add(record)
            db.commit()

        return True

    except Exception as error:
        print(f"Process database error: {error}")
        return False


def prime_cpu_counters():

    for process in psutil.process_iter():

        try:
            process.cpu_percent(interval=None)

        except (
            psutil.AccessDenied,
            psutil.NoSuchProcess,
            psutil.ZombieProcess
        ):
            continue


def collect_process_snapshots():

    total = 0
    saved = 0

    for process in psutil.process_iter():

        try:
            details = get_process_details(process)

            if details is not None:
                total += 1

                if save_process_snapshot(details):
                    saved += 1

        except (
            psutil.AccessDenied,
            psutil.NoSuchProcess,
            psutil.ZombieProcess
        ):
            continue

    print(
        f"Process snapshot completed | "
        f"Collected: {total} | Saved: {saved}",
        flush=True
    )


def start_process_monitor(interval=5, stop_event=None):

    if stop_event is None:
        stop_event = threading.Event()

    print("Process monitoring is running.")
    print(f"Snapshot interval: {interval} seconds.")

    prime_cpu_counters()

    while not stop_event.wait(interval):
        collect_process_snapshots()

    print("Process monitoring stopped.")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="RDRS Process Monitor"
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect one process snapshot"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="Seconds between snapshots"
    )

    args = parser.parse_args()

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    if args.once:
        collect_process_snapshots()
    else:
        stop_event = threading.Event()

        try:
            start_process_monitor(args.interval, stop_event)
        except KeyboardInterrupt:
            stop_event.set()
