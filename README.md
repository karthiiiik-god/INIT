# SHIELD — Digital Forensic Investigation System

SHIELD is a digital forensic investigation workspace for **Checkpoint 1: employee activity** and **Checkpoint 2: phishing and sender impersonation**. It analyzes supplied evidence using explainable rules and gives investigators a place to review the source, add notes, and track case status. A detection is an investigative lead, not a conclusion about intent.

## Features

- Dashboard metrics and interactive activity and risk charts backed by SQLite data.
- CSV validation, row-level error reporting, duplicate record suppression, and preservation of each accepted source row and its original employee fields.
- Seven configurable rule families: confidential bulk downloads, sensitive off-hours access, repeated restricted access, unauthorized access, repeated failed logins, external transfers of sensitive files, and unusual file deletion bursts.
- Incident search and risk/status filters, associated source records, rule explanations, and evidence timelines.
- Persistent investigation notes and status history: Open, Under Investigation, Resolved, and False Positive.
- A downloadable 120-row sample dataset with known examples for exercising the detection rules.
- Email evidence intake for `.eml`, `.txt`, and `.csv`, with preserved source content, hashes for uploaded messages, validation feedback, and duplicate suppression.
- Static phishing and impersonation signals for sender lookalikes, claimed executive/internal identities, Reply-To mismatch, suspicious URL patterns, credential requests, urgent language, risky attachment names, and supplied SPF/DKIM/DMARC failures.
- Explainable per-message risk scores, email investigation notes and status history, trusted-domain management, and email dashboard charts and alert lists.
- Downloadable 120-row synthetic email dataset plus safe EML and TXT examples in `backend/sample_data/emails/`.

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
              emails · email_analysis · email_indicators · email_investigations
              trusted_domains · email_investigation_notes
```

The frontend is in `frontend/`. The FastAPI application and SQLite database code are in `backend/app/`. The database is created at `backend/shield.db` the first time the API starts. Startup also applies a narrow additive migration for email fields missing from databases created by earlier Checkpoint 2 versions, preserving existing rows. Set `SHIELD_DATABASE_URL` to use a different SQLAlchemy database URL.

## Requirements

- Python 3.10 or newer
- Node.js 20.19+ or 22.12+ (required by the current Vite line)
- npm

## Install and run

Install dependencies once, then open two terminals from the repository root to run SHIELD.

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

For later runs, **do not recreate `.venv` or reinstall packages**. In the backend terminal, activate the existing environment and start Uvicorn. In the frontend terminal, run `npm run dev`. Leave each server running in its own terminal; if the Vite command reports another process already owns port 5173, use that existing URL or stop its terminal with `Ctrl+C` before starting it again.

## Sample data and API

For Checkpoint 1, use **Upload evidence → Download sample CSV** or open the ready-to-upload [activity_samples.csv](</C:/Users/User/Documents/ChatGPT/INITCYBER/backend/sample_data/activity_samples.csv>). The API also serves a fresh copy from `GET http://127.0.0.1:8000/api/sample-dataset`. Reuploading the same event rows does not create duplicate activity records or duplicate incidents.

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
| POST | `/api/emails/upload` | Validate, store, and statically analyze `.eml`, `.txt`, or `.csv` files |
| GET | `/api/emails` | Search/filter email evidence and risk results |
| GET | `/api/emails/{email_id}` | Email evidence, indicators, metadata, and investigation history |
| POST | `/api/emails/{email_id}/analyze` | Re-run the static rules using current trusted domains |
| GET | `/api/emails/{email_id}/evidence` | Download the preserved original evidence |
| GET/POST/DELETE | `/api/trusted-domains` | List, add, or deactivate trusted sender domains |
| GET | `/api/email-investigations` | List suspicious email investigations |
| PATCH | `/api/email-investigations/{id}/status` | Update case status and append audit history |
| POST | `/api/email-investigations/{id}/notes` | Add an investigator note |
| GET | `/api/email-dashboard/stats` | Database-backed email metrics, alerts, trends, and senders |
| GET | `/api/emails/sample-dataset` | Download 120 synthetic email records |

### Checkpoint 2 email analysis

CSV headers are case-insensitive. `subject` and `body` are required; sender, recipient, date, Reply-To, CC, attachment filenames, and authentication results are optional. Supported aliases include `from`, `from_email`, `from_name`, `to`, `to_email`, `message`, and `email_body`. Each uploaded file is limited to 10 MB and each batch to 40 MB. Re-uploaded evidence is skipped by content fingerprint.

Risk is the sum of configurable rule weights, capped at 100: Low 0–24, Medium 25–49, High 50–74, Critical 75–100. Defaults are defined in `backend/app/detection/email_engine.py`; override selected rule weights with a JSON object in `SHIELD_EMAIL_RISK_WEIGHTS`. For a real deployment, configure the sender domains with comma-separated `SHIELD_TRUSTED_DOMAINS` before the backend's first start. The demo seeds `shield.example` when no company domains are configured. Changing trusted domains affects new uploads and messages explicitly re-analyzed from the investigation drawer.

This is static triage: SHIELD does not fetch URLs, execute/open attachments, follow redirects, or use an external threat-intelligence service. Authentication is reported as `NOT PROVIDED` when absent. Email risk flags need an investigator's review and do not prove that a message is malicious.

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

Run the backend unit checks from `backend/` with `python -m unittest discover -s tests`. Verification also includes a production frontend build, Python compilation, API health checks, the C1 and C2 sample upload flows, deduplication, parsing of EML/TXT/CSV, email analysis and dashboard routes, status/notes persistence, trusted-domain updates, and original-evidence download.

## Scope and limitations

SHIELD uses local SQLite, deterministic rule-based detections, and synthetic sample evidence. It does not authenticate investigators, ingest a live identity provider or endpoint platform, establish attribution, generate PDFs, or implement later hackathon checkpoints. Deploy behind appropriate access controls and use a secured database before handling real employee evidence.

