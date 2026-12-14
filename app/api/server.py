import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.database.database import init_db
from app.detectors.file_monitor import start_monitoring
from app.detectors.process_monitor import start_process_monitor


BASE_DIR = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = BASE_DIR / "app" / "dashboard"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure database tables exist without deleting existing records.
    init_db()

    stop_event = threading.Event()
    monitor_threads = []

    # Start monitoring only when explicitly enabled.
    monitoring_enabled = (
        os.getenv("RDRS_START_MONITORS", "false").lower() == "true"
    )

    if monitoring_enabled:
        interval = int(os.getenv("RDRS_PROCESS_INTERVAL", "5"))

        if interval < 1:
            raise ValueError("RDRS_PROCESS_INTERVAL must be at least 1")

        file_thread = threading.Thread(
            target=start_monitoring,
            args=(stop_event,),
            name="RDRS-File-Monitor"
        )

        process_thread = threading.Thread(
            target=start_process_monitor,
            args=(interval, stop_event),
            name="RDRS-Process-Monitor"
        )

        monitor_threads = [file_thread, process_thread]

        for thread in monitor_threads:
            thread.start()

        print("RDRS monitoring threads started.", flush=True)

    app.state.monitor_stop_event = stop_event

    try:
        yield
    finally:
        stop_event.set()

        for thread in monitor_threads:
            thread.join(timeout=10)

        print("RDRS monitoring threads stopped.", flush=True)


app = FastAPI(
    title="RDRS API",
    description="Ransomware Detection and Response System",
    version="1.0.0",
    lifespan=lifespan
)

app.include_router(router)


@app.get("/", include_in_schema=False)
def dashboard_home():
    index_file = DASHBOARD_DIR / "index.html"

    if not index_file.exists():
        return {
            "application": "RDRS",
            "message": "Dashboard HTML file not found."
        }

    return FileResponse(index_file)


@app.get("/dashboard", include_in_schema=False)
def dashboard_redirect():
    return RedirectResponse(url="/dashboard/")


app.mount(
    "/dashboard",
    StaticFiles(
        directory=str(DASHBOARD_DIR),
        html=True
    ),
    name="dashboard"
)
