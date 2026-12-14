# RDRS — Ransomware Detection and Response System

## 1. Project Overview

RDRS (Ransomware Detection and Response System) is a Python-based defensive security application designed to detect ransomware-like activity through real-time file monitoring, entropy analysis, process monitoring, and rule-based threat scoring.

The system monitors a dedicated sandbox directory, identifies suspicious file activity, calculates a threat score, generates alerts and incidents, and preserves copies of affected files in quarantine for investigation.

This project is developed for educational and defensive cybersecurity purposes.

## 2. Key Features

- **Real-Time File Monitoring:** Monitors file creation, modification, deletion, and renaming using Watchdog.
- **Entropy Analysis:** Identifies files with unusually high entropy that may indicate encryption-like activity.
- **Behavioral Detection:** Detects rapid file modifications, mass renaming, and file extension changes using a sliding time window.
- **Threat Scoring:** Calculates a threat score between 0 and 100 using weighted detection signals.
- **Threat Classification:** Categorizes activity as Normal, Warning, or Critical.
- **Process Monitoring:** Collects process information and CPU usage periodically.
- **Incident Management:** Records suspicious activity, alerts, and affected files in an SQLite database.
- **Evidence Quarantine:** Copies suspicious files into a quarantine directory while preserving their originals.
- **REST API:** Provides endpoints through FastAPI to access system information.
- **Security Dashboard:** Displays threat status, alerts, file activity, CPU usage, and entropy history.
- **Incident Reports:** Generates JSON and CSV reports for investigation.
- **Automated Testing:** Includes unit and integration tests using pytest.

## 3. Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python 3.12 |
| Backend API | FastAPI |
| Database | SQLite |
| ORM | SQLAlchemy |
| File Monitoring | Watchdog |
| Process Monitoring | psutil |
| Entropy Analysis | NumPy / Python |
| Dashboard | HTML, CSS, JavaScript |
| Logging | Loguru |
| Testing | Pytest, pytest-cov |
| Containerization | Docker, Docker Compose |

## 4. Threat Detection and Scoring

RDRS uses a weighted rule-based scoring mechanism.

| Detection Signal | Weight |
|---|---:|
| Rapid Encryption-like Activity | 40 |
| Mass File Renaming | 30 |
| High File Entropy | 25 |
| CPU Spike | 15 |
| Unknown Program | 10 |

The final score is capped at 100.

### Threat Classification

| Threat Score | Threat Level |
|---|---|
| 0–39 | Normal |
| 40–69 | Warning |
| 70–100 | Critical |

When suspicious activity reaches the Critical level, RDRS creates or updates an incident, generates an alert, and copies relevant evidence into quarantine.

## 5. Project Structure

```text
rdrs/
│
├── app/
│   ├── api/
│   │   ├── routes.py
│   │   ├── schemas.py
│   │   └── server.py
│   │
│   ├── core/
│   │   ├── config.py
│   │   ├── entropy.py
│   │   ├── logging_config.py
│   │   └── quarantine.py
│   │
│   ├── dashboard/
│   │   ├── index.html
│   │   ├── style.css
│   │   └── script.js
│   │
│   ├── database/
│   │   ├── database.py
│   │   └── models.py
│   │
│   ├── detectors/
│   │   ├── detection_engine.py
│   │   ├── file_monitor.py
│   │   ├── process_monitor.py
│   │   └── threat_scoring.py
│   │
│   └── reports/
│       └── report_generator.py
│
├── data/
│   ├── sandbox/
│   ├── quarantine/
│   └── rdrs.db
│
├── logs/
├── tests/
├── config.yaml
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
└── README.md
```

## 6. Installation and Setup

### Prerequisites

- Python 3.12 or newer
- Docker Desktop
- Docker Compose

### Run Locally

Clone the repository and enter the project directory:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd rdrs
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the application:

```bash
uvicorn app.api.server:app --host 127.0.0.1 --port 8000 --reload
```

Open the dashboard:

http://127.0.0.1:8000

API documentation:

http://127.0.0.1:8000/docs

**Note:** The local API startup command serves the API and dashboard. To start the standalone monitoring application locally, use:

```bash
python -m app.main
```

## 7. Docker Deployment

RDRS supports containerized deployment using Docker Compose.

Build and start the application:

```bash
docker compose up --build
```

Open the dashboard:

http://localhost:8001

API documentation:

http://localhost:8001/docs

Run in the background:

```bash
docker compose up -d --build
```

View application logs:

```bash
docker compose logs -f
```

Stop the application:

```bash
docker compose down
```

Docker Compose mounts the following host directories to preserve data:

- `./data` — database, sandbox files, and quarantine evidence.
- `./logs` — application logs.
- `./config.yaml` — application configuration.

Stopping or rebuilding the container does not intentionally delete these host files.

## 8. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Checks application health |
| GET | `/status` | Retrieves current threat status |
| GET | `/alerts` | Retrieves security alerts |
| GET | `/events` | Retrieves file activity events |
| GET | `/processes` | Retrieves process information |
| GET | `/top-files` | Retrieves frequently modified files |
| GET | `/entropy` | Retrieves entropy analysis history |
| GET | `/reports` | Lists generated reports |
| POST | `/scan` | Runs a detection scan |
| POST | `/settings` | Updates configuration |
| GET | `/reports/{id}/json` | Downloads a JSON incident report |
| GET | `/reports/{id}/csv` | Downloads a CSV incident report |

Interactive API documentation is available at `/docs`.

## 9. Testing

Run the complete test suite:

```bash
python -m pytest tests/ -v
```

Run tests with coverage:

```bash
python -m pytest tests/ -q --cov=app --cov-report=term-missing
```

The completed test suite has previously achieved:

- **114 passing tests**
- **90% code coverage**

These results reflect the latest completed local test run; rerun the commands to verify the current version.

## 10. Safety and Responsible Use

RDRS is strictly a defensive educational project.

- Testing is restricted to disposable files inside `data/sandbox`.
- Never use real ransomware or malicious software.
- Original files are preserved during evidence quarantine.
- Do not test against personal files, operating system directories, or other people's systems.
- Docker process monitoring observes processes inside the container, not all processes running on the macOS host.
- RDRS is a prototype and is not intended to replace enterprise endpoint security software.

## 11. Future Improvements

- Host-level process monitoring integration.
- Improved process-to-file activity correlation.
- More advanced behavioral detection.
- Enhanced incident investigation and reporting.
- Authentication and role-based dashboard access.
- Additional deployment and integration options.

## 12. Project Objective

The objective of RDRS is to demonstrate how real-time file-system monitoring, entropy analysis, behavioral detection, threat scoring, incident management, and evidence preservation can be combined into a practical defensive security application.