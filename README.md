# SHIELD — Digital Forensic Investigation System

SHIELD is a focused first version for **Checkpoint 1: Who leaked the data?** It analyzes employee activity CSVs, flags explainable potential data-loss incidents, and gives investigators a place to review evidence, add notes, and track case status. A detection is an investigative lead, not a conclusion about intent.

## Features

- Dashboard metrics and interactive activity and risk charts backed by SQLite data.
- CSV validation, row-level error reporting, duplicate record suppression, and preservation of each accepted source row and its original employee fields.
- Seven configurable rule families: confidential bulk downloads, sensitive off-hours access, repeated restricted access, unauthorized access, repeated failed logins, external transfers of sensitive files, and unusual file deletion bursts.
- Incident search and risk/status filters, associated source records, rule explanations, and evidence timelines.
- Persistent investigation notes and status history: Open, Under Investigation, Resolved, and False Positive.
- A downloadable 120-row sample dataset with known examples for exercising the detection rules.

## Architecture

```text
React + Vite + Tailwind + Recharts
          │ /api (Vite proxy in development)
          ▼
FastAPI routes ── Pandas CSV intake
          │
          ├── Rule-based detection engine
          └── SQLAlchemy ── SQLite
              employees · activity_logs · incidents · investigation_notes
```

The frontend is in `frontend/`. The FastAPI application and SQLite database code are in `backend/app/`. The database is created at `backend/shield.db` the first time the API starts. Set `SHIELD_DATABASE_URL` to use a different SQLAlchemy database URL.

## Requirements

- Python 3.10 or newer
- Node.js 20.19+ or 22.12+ (required by the current Vite line)
- npm

## Install and run

Open two terminals from the repository root.

### Backend (PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Backend (macOS / Linux)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://127.0.0.1:5173`). API documentation is available at `http://127.0.0.1:8000/docs`.

## Sample data and API

Use **Upload evidence → Download sample CSV** in the interface, or download it directly from `GET http://127.0.0.1:8000/api/sample-dataset`. Reuploading the same event rows does not create duplicate activity records or duplicate incidents.

The primary endpoints are:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | API health check |
| POST | `/api/uploads` | Validate, store, and analyze a CSV |
| GET | `/api/activities` | Search original activity records |
| GET | `/api/incidents` | Search and filter detections |
| GET | `/api/incidents/{incident_id}` | Incident, evidence, and investigation history |
| PATCH | `/api/incidents/{incident_id}/status` | Update status and append audit history |
| POST | `/api/incidents/{incident_id}/notes` | Add an investigation note |
| GET | `/api/dashboard/stats` | Database-backed dashboard metrics |
| GET | `/api/sample-dataset` | Download 120 simulated activity records |

## Detection thresholds

Set these environment variables before starting the backend to tune rule counts:

| Variable | Default |
| --- | ---: |
| `SHIELD_BULK_DOWNLOAD_COUNT` | 5 events in 1 hour |
| `SHIELD_RESTRICTED_ACCESS_COUNT` | 3 events in 60 minutes |
| `SHIELD_FAILED_LOGIN_COUNT` | 5 events in 15 minutes |
| `SHIELD_FILE_DELETION_COUNT` | 3 events in 1 hour |

Sensitive access outside 22:00–06:00 UTC and explicit external-transfer events are single-event rules. The rules use the activity text, status, sensitivity label, and timestamp supplied in the CSV; investigators should validate source-system semantics and the employee's expected work schedule.

## CSV schema

The CSV must include these headers (case-insensitive):

```text
employee_id,employee_name,department,activity,file_name,file_sensitivity,timestamp,ip_address,status
```

Each non-empty field is required. Timestamps must be parseable. Rows with invalid values are skipped and listed in the upload result. Duplicate event rows are fingerprinted and ignored on subsequent uploads.

## Testing

This repository does not add a standalone test suite. The first-version verification checklist is to start both services, check `/api/health`, download and upload the sample CSV, inspect the analysis summary and detected incidents, open an incident, add a note, change its status, and refresh the dashboard. Invalid CSVs can be checked by removing a required header or using a malformed timestamp.

## Scope and limitations

This version implements only Checkpoint 1. It uses local SQLite, deterministic rule-based detections, and simulated sample evidence. It does not authenticate investigators, ingest a live identity provider or endpoint platform, establish attribution, generate PDFs, or implement later hackathon checkpoints. Deploy behind appropriate access controls and use a secured database before handling real employee evidence.

