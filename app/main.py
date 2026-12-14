
import argparse
import threading

from app.detectors.file_monitor import start_monitoring
from app.detectors.process_monitor import start_process_monitor


def main():

    parser = argparse.ArgumentParser(
        description="RDRS - Ransomware Detection and Response System"
    )

    parser.add_argument(
        "--watch",
        type=str,
        help="Monitoring folder argument; actual folders are configured in config.yaml"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="Process snapshot interval in seconds"
    )

    args = parser.parse_args()

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    stop_event = threading.Event()

    file_thread = threading.Thread(
        target=start_monitoring,
        args=(stop_event,),
        name="RDRS-File-Monitor"
    )

    process_thread = threading.Thread(
        target=start_process_monitor,
        args=(args.interval, stop_event),
        name="RDRS-Process-Monitor"
    )

    try:
        print("\nStarting RDRS monitoring system...\n")

        file_thread.start()
        process_thread.start()

        print("\nRDRS is monitoring files and processes.")
        print("Press Ctrl + C to stop all monitoring.\n")

        while True:
            stop_event.wait(1)

    except KeyboardInterrupt:
        print("\nShutdown requested.")

    finally:
        stop_event.set()

        if file_thread.is_alive():
            file_thread.join()

        if process_thread.is_alive():
            process_thread.join()

        print("\nRDRS monitoring system stopped.")


if __name__ == "__main__":
    main()
