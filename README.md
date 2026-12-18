# SHIELD — Enterprise Identity, Endpoint Monitoring & Digital Forensics

SHIELD preserves its existing **Checkpoint 1 activity evidence** and **Checkpoint 2 email phishing/impersonation** modules, and adds managed employee identities, MFA, role-controlled access, endpoint event intake, simulated file-sharing monitoring, server-side endpoint detections, and employee forensic timelines. It starts as a simulated company. A detection is an investigative lead, not a conclusion about intent.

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
- Managed employee identities kept separate from CSV-derived activity employees, with admin registration, account status, role assignment, temporary passwords, and device association.
- Argon2id password storage, email OTP MFA, one-time OTP challenges, attempt limits, account lockout, HTTP-only session cookies, CSRF checks, and backend-enforced role permissions.
- A prototype SHIELD identity provider and SMTP OTP delivery. The UI labels prototype sign-in as simulated; it does not claim Windows, Active Directory, or Entra authentication.
- A separate authorized Windows agent with configured-folder file create/modify/delete notifications, optional Windows Security file-access events, allowlisted process starts and network-connection metadata, removable-media discovery where the OS exposes it, durable offline event buffering, and agent-process session events. It sends metadata, not file contents.
- Device-token authenticated FastAPI event ingestion, employee/device binding, input validation, event-ID deduplication, timestamp preservation, server-resolved file classification, and session correlation.
- Simulated file-share events, destination classification against trusted company domains, and a recorded sharing queue.
- Server-derived endpoint/authentication alerts for bulk sensitive downloads, denied access, repeated restricted-resource access, suspicious external sharing, off-hours activity, failed logins, and removable media. Alert status and investigation notes are retained.
- An endpoint dashboard with registered devices, active/stale sessions, source-labelled file events, sharing activity, alerts, and a combined employee timeline for auth, C1 CSV activity, endpoint events, and detections.
- Integration contracts and a status view for Microsoft Active Directory, Microsoft Entra ID, Sysmon, Windows Event Forwarding, Microsoft 365, SharePoint, OneDrive, and database audit sources. Unconfigured integrations are shown as unconfigured.

## Architecture

```text
React + Vite + Tailwind + Recharts
          │ /api (Vite proxy in development)
          ▼
FastAPI routes ── Pandas CSV intake
          │
          ├── C1/C2 rule-based detections
          ├── Identity provider + MFA + RBAC
          ├── Managed device event intake ── separate Windows agent
          ├── Session, sharing, and security-alert services
          └── SQLAlchemy ── SQLite
              employees · activity_logs · incidents · investigation_notes
              emails · email_analysis · email_indicators · email_investigations
              trusted_domains · email_investigation_notes
              identity_employees · access_requests · app_users · auth_sessions · auth_events
              managed_devices · browser_client_registrations · auth_session_devices
              forensic_sessions · endpoint_events · endpoint_event_integrity · file_sharing_events
              resource_classifications · resource_department_access · security_alerts
              security_alert_history · security_alert_notes
```

The frontend is in `frontend/`. The FastAPI application is in `backend/app/`; the separately installable endpoint agent is in `backend/agent/`. New tables are created additively at startup. The existing C1/C2 tables and routes remain in place. The default database is `backend/shield.db`; set `SHIELD_DATABASE_URL` to use a different SQLAlchemy database URL.

## Requirements

- Python 3.10 or newer
- Node.js 20.19+ or 22.12+ (required by the current Vite line)
- npm
- For the Windows agent: Windows 10/11 or Windows Server, Python 3.10+, and the separate dependencies in `backend/agent/requirements.txt`.

## Install and run

Install dependencies once, then open two terminals from the repository root to run SHIELD.

### Backend (PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m app.bootstrap_admin
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Backend (macOS / Linux)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.bootstrap_admin
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal (normally `http://127.0.0.1:5173`). API documentation is available at `http://127.0.0.1:8000/docs`.

`python -m app.bootstrap_admin` is a one-time local-console setup. It prompts for the first super-admin identity and password; it does not create a default username or password. In local development, a sign-in code is written to a short-lived message file in `backend/.dev_mailbox/`; open the newest message to retrieve it. The code is not displayed in the browser or returned by the API. For an existing installation, do not run the bootstrap command again once an active super admin exists.

For later runs, **do not recreate `.venv` or reinstall packages**. In the backend terminal, activate the existing environment and start Uvicorn. In the frontend terminal, run `npm run dev`. Leave each server running in its own terminal; if the Vite command reports another process already owns port 5173, use that existing URL or stop its terminal with `Ctrl+C` before starting it again.

### Demo from another computer on the same private network

Run both servers on the host laptop. Keep the backend command bound to `127.0.0.1`; the Vite proxy forwards browser API calls to it. Stop any existing frontend server with `Ctrl+C`, then start the frontend with:

```powershell
cd frontend
npm run dev:lan
```

On the host laptop, run `ipconfig` and find its Wi-Fi IPv4 address. On the other computer, open `http://<host-laptop-ip>:5173` (for example, `http://192.168.1.20:5173`), not `127.0.0.1`; on the other computer, `127.0.0.1` refers to itself. Keep both laptops on the same trusted private network. If Windows Firewall prompts on the host, allow Node/Vite on the private network. Local development OTPs remain in the host laptop's `backend/.dev_mailbox/` folder for the admin to retrieve and share during the demo.

## Sample data and API

For Checkpoint 1, use **Upload evidence → Download sample CSV** or open the ready-to-upload [120-row activity sample](</C:/Users/User/Documents/ChatGPT/INITCYBER/backend/sample_data/activity_samples.csv>). For a larger test, upload the [2,500-row activity sample](</C:/Users/User/Documents/ChatGPT/INITCYBER/backend/sample_data/activity_samples_2500.csv>). The API also serves a fresh 120-row copy from `GET http://127.0.0.1:8000/api/sample-dataset`. Reuploading the same event rows does not create duplicate activity records or duplicate incidents.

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

All C1/C2 evidence, dashboard, and investigation APIs require a SHIELD session and an allowed role. `/api/health` and the synthetic sample-dataset download routes remain public. Authentication is cookie-based; mutating browser requests also require the CSRF token header.

### Identity and endpoint APIs

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/auth/login` | Check a SHIELD employee ID/email and password; begin MFA |
| POST | `/api/auth/verify-otp` | Verify a one-time email OTP and create a session |
| GET/POST | `/api/auth/me`, `/api/auth/logout` | Read current SHIELD identity and end the session |
| POST | `/api/auth/access-requests` | Submit an employee access request and send email verification |
| POST | `/api/auth/access-requests/verify` | Verify the requester's email; admin approval is still required |
| POST | `/api/auth/resend-otp` | Request a rate-limited sign-in OTP resend |
| POST | `/api/auth/change-password` | Change a temporary password; revoke current sessions |
| GET/POST | `/api/admin/employees` | View/register managed SHIELD identities |
| PATCH | `/api/admin/employees/{id}/role` | Change a role under super-admin checks |
| PATCH | `/api/admin/employees/{id}/status` | Suspend/reactivate an account |
| POST | `/api/admin/employees/{id}/password-reset` | Set a temporary password and require a change |
| POST | `/api/admin/devices` | Register a simulated or Windows-agent device; return its token once |
| POST | `/api/admin/devices/{id}/revoke` | Revoke a device token and end its active sessions |
| GET | `/api/admin/access-requests` | Review verified employee access requests |
| PATCH | `/api/admin/access-requests/{id}` | Approve or reject a verified employee request |
| GET/POST | `/api/admin/sessions`, `/api/admin/sessions/{id}/revoke` | Review and revoke active SHIELD sessions |
| POST | `/api/employee/devices/request` | Let an employee request approval for a Windows agent |
| POST | `/api/admin/devices/{id}/approve` or `/reject` | Approve/reject a device request; show a new agent token once on approval |
| POST | `/api/admin/classifications` | Set the server-side classification for a resource identifier |
| POST | `/api/endpoint/events` | Accept validated, deduplicated Windows-agent event batches using a device token |
| POST | `/api/simulated/events` | Accept simulated company event records from an authorized investigator |
| GET | `/api/endpoint/events`, `/api/endpoint/sessions` | Review endpoint events and device sessions |
| GET | `/api/sharing/events` | Review stored file-sharing events (also readable by Finance) |
| GET/PATCH/POST | `/api/security/alerts` | Review endpoint/auth alerts, update status, and add investigation notes |
| GET | `/api/forensics/timeline/{employee_id}` | Combine managed-identity auth events, C1 CSV evidence, endpoint events, and alerts |
| GET | `/api/endpoint/summary` | Database-backed employee/device/approval/activity/risk metrics |
| GET | `/api/forensics/integrity` | Verify the endpoint-evidence SHA-256 chain |
| GET | `/api/integrations/status` | Show active prototype sources and unconfigured future adapters |

### Roles

| Role | Main access |
| --- | --- |
| Super Admin | Full SHIELD administration |
| Security Admin | Employee/device administration, trusted domains, alerts, and investigation workspace |
| Investigator | C1/C2 evidence review, investigation notes/status, simulated endpoint input, timelines, and alerts |
| HR | Managed identity directory read access |
| Finance | File-sharing report read access |
| Employee | Own simulated SHIELD profile and session |

Roles are checked in FastAPI dependencies for protected APIs; hiding a frontend link is not the security boundary. CSV-imported C1 employees remain separate from managed login identities. Register the same employee ID in both sources when a combined employee timeline is needed.

### First-login demo

1. Start the backend and frontend, then open the Vite URL.
2. Sign in as the super-admin created by `python -m app.bootstrap_admin`.
3. In local development, open the newest message under `backend/.dev_mailbox/` and enter its one-time OTP. Codes are never shown in the browser/API response or application logs.
4. Open **Employee identities** and register a test employee, or sign out and use **Request first-time access**. A new employee verifies their email, then an administrator approves the request in **Access approvals**. The employee still needs a separately approved browser/device before getting a session.
5. Open **Endpoint monitoring**, register a device in `SIMULATED` mode, and select it in the simulation form. For a Windows agent, the employee submits an enrollment request from their profile, an administrator approves it in **Access approvals**, and SHIELD shows the device token once.
6. Record five `DOWNLOAD` events for `Demo/QuarterlyForecast.xlsx`, three `FILE_ACCESS` events for `Demo/CustomerExport.csv`, one `ACCESS_DENIED`, one external `FILE_SHARE`, and a removable-media event. These generate server-side alerts from stored events and resource policy.
7. Review alert explanations and evidence, change an alert status, add a note, and load the employee timeline. Register the identity using the same ID as a C1 CSV record to see both sources on that timeline.
8. Existing **Upload evidence** and **Email security** pages still accept the checkpoint sample datasets.

The seeded resource identifiers are synthetic demo policy. Administrators can add an exact Windows path or other resource identifier with a server-side classification. A device cannot assign itself a sensitivity or alert score.

### Checkpoint 2 email analysis

CSV headers are case-insensitive. `subject` and `body` are required; sender, recipient, date, Reply-To, CC, attachment filenames, and authentication results are optional. Supported aliases include `from`, `from_email`, `from_name`, `to`, `to_email`, `message`, and `email_body`. Each uploaded file is limited to 10 MB and each batch to 40 MB. Re-uploaded evidence is skipped by content fingerprint.

Risk is the sum of configurable rule weights, capped at 100: Low 0–24, Medium 25–49, High 50–74, Critical 75–100. Defaults are defined in `backend/app/detection/email_engine.py`; override selected rule weights with a JSON object in `SHIELD_EMAIL_RISK_WEIGHTS`. For a real deployment, configure the sender domains with comma-separated `SHIELD_TRUSTED_DOMAINS` before the backend's first start. The demo seeds `shield.example` when no company domains are configured. Changing trusted domains affects new uploads and messages explicitly re-analyzed from the investigation drawer.

This is static triage: SHIELD does not fetch URLs, execute/open attachments, follow redirects, or use an external threat-intelligence service. Authentication is reported as `NOT PROVIDED` when absent. Email risk flags need an investigator's review and do not prove that a message is malicious.

## Identity, MFA, and production configuration

The default provider is a local SHIELD prototype identity. It uses Argon2id hashes, one-time email OTP challenges, server-side roles, short idle/absolute sessions, an HTTP-only session cookie, CSRF validation, login throttles, and account lockout. For local development, a random signing secret is created in `backend/.dev_auth_secret` and reused across backend reloads so valid OTPs are not invalidated by the reloader. Keep this file on the same local machine and do not commit or copy it. Development OTPs are written to a local mailbox folder; the current attempt's exact message filename appears on the verification screen. A new code replaces the prior local message for that recipient. The OTP expires after five minutes, the message is deleted after verification, and old files are pruned on a later OTP delivery. Codes are never returned by an API or printed to application logs. Set `SHIELD_OTP_MODE=smtp` with SMTP credentials to deliver codes by email.

For email delivery, set these variables **before starting the backend**. Use either SMTP STARTTLS (default) or implicit TLS (`SHIELD_SMTP_SSL=1`):

```powershell
$env:SHIELD_OTP_MODE = 'smtp'
$env:SHIELD_SMTP_HOST = 'smtp.company.example'
$env:SHIELD_SMTP_PORT = '587'
$env:SHIELD_SMTP_FROM = 'shield@company.example'
$env:SHIELD_SMTP_USERNAME = 'shield-smtp-user'
$env:SHIELD_SMTP_PASSWORD = '<load from your secret manager>'
$env:SHIELD_TRUSTED_DOMAINS = 'company.example,subsidiary.example'
```

For a central company deployment, install the API on an always-on server reachable from managed networks. Publish one company HTTPS URL for employees and agent devices, terminate TLS at a reverse proxy/load balancer, and route `/api` to FastAPI. Keep Uvicorn on a private interface (or localhost behind a same-host proxy); do not expose its development server directly to the internet. Put the frontend behind that same URL where possible. If frontend and API use different origins, set `SHIELD_CORS_ORIGINS` to the exact trusted frontend origins before starting the backend. Provide DNS, firewall/VPN access, TLS certificates, monitoring, backups, database permissions, and company identity/approval processes.

For production, also set `SHIELD_ENV=production`, a stable high-entropy `SHIELD_AUTH_SECRET` from your secret manager, `SHIELD_OTP_MODE=smtp`, a secured database URL, and HTTPS at the application ingress. Production mode refuses local-mailbox OTP delivery and rejects non-HTTPS device event ingestion. Keep the auth secret stable across API restarts. Do not set `SHIELD_IDENTITY_PROVIDER` to `ad` or `entra`: those provider interfaces are present, but the adapters are not configured and login fails closed with HTTP 503. The prototype identity is not Windows, Active Directory, or Entra authentication.

## Windows endpoint agent

Register a managed identity and then a `WINDOWS_AGENT` device in **Endpoint monitoring**. Copy the device token from the response panel immediately; SHIELD stores only its high-entropy token hash. On the authorized managed Windows device, create a controlled test folder and start the separate agent environment from PowerShell:

```powershell
cd backend\agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\Documents\SHIELD-Sample" | Out-Null
$env:SHIELD_API_URL = 'http://127.0.0.1:8000/api'
$env:SHIELD_DEVICE_ID = '<device ID shown in SHIELD>'
$env:SHIELD_EMPLOYEE_ID = '<employee ID assigned to that device>'
$env:SHIELD_WATCH_PATHS = "$env:USERPROFILE\Documents\SHIELD-Sample"
$env:SHIELD_DEVICE_TOKEN = [System.Net.NetworkCredential]::new('', (Read-Host 'One-time device token' -AsSecureString)).Password
python -m shield_agent
```

Use the loopback HTTP URL only when the agent and SHIELD backend are on the same development computer. For a different device, set an HTTPS API URL. The employee ID and device ID must match the server registration; event ownership is derived from the authenticated device token.

The watcher records configured-folder create/modify/delete notifications (through Windows directory change notifications) and does not read file contents. The optional Security log collector queries only file-access events 4663/4656, then filters to the current Windows user and configured roots. Windows auditing and matching object SACLs must be enabled; reading the Security log may require additional local rights. The agent reports when those events are unavailable and continues the folder collector. Process collection is limited to `SHIELD_PROCESS_ALLOWLIST` names (default `7z.exe,robocopy.exe`); it records process names, not command lines. Optional network metadata collection is off by default; configure `SHIELD_NETWORK_PROCESS_ALLOWLIST` to collect process name, remote IP, port, and protocol for matching processes. This is only a correlation lead and does not prove a transfer. Removable media collection depends on the OS reporting a removable partition. Session login/logout records describe the agent process lifecycle; they do not validate a Windows or domain login. Offline event metadata persists in a bounded SQLite outbox at `%LOCALAPPDATA%\SHIELD\agent-outbox.sqlite3`; it retries after connectivity returns and is deleted only after API acknowledgment.

Resources can be assigned Public, Internal, Confidential, Highly Confidential, or Restricted classification and optional allowed departments. These policies are server-side and cannot be set by the endpoint agent. The SHA-256 event chain and alert status history make database edits detectable during checks; they are not external/WORM evidence storage and do not protect against a privileged operator who can rewrite both data and chain. Use protected backups or a separate signed audit service for stronger evidentiary retention.

To exercise the agent, create or modify files inside the configured sample folder and review **Latest endpoint events**. For real Windows access events, follow the Windows audit policy and SACL guidance linked from the integration notes; merely starting the agent does not enable auditing.

## Enterprise integration status

The contracts in `backend/app/integrations/contracts.py` define identity, event-source, and sharing connector boundaries. The status view distinguishes active simulated sources from optional agent collectors and unconfigured connectors. The following are not claimed as connected: Active Directory, Microsoft Entra ID, Sysmon, Windows Event Forwarding, Microsoft 365, SharePoint, OneDrive, and database audit logs. Sharing inputs beyond the controlled simulator are not enabled. A future adapter must use an authorized vendor/source API and map its evidence into the validated SHIELD event schema. The agent's allowlisted network metadata is local endpoint telemetry, not a network sensor or complete company traffic feed.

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

Run from `backend/`:

```powershell
python -m compileall -q app agent/shield_agent tests
python -m unittest discover -s tests -v
```

Run the frontend production build from `frontend/` with `npm run build`. The backend checks cover the original C2 analysis/migration suite, MFA expiry/replay/lockout, forced password changes, role/CSRF denial, device identity checks, event deduplication, session/timeline mapping, server-side detections, and agent collector scope. A live API smoke check should also be run when changing auth, cookies, CORS, or device transport.

## Scope and limitations

SHIELD uses local SQLite and deterministic, explainable rules. C1 incidents retain the existing incident schema; endpoint/auth alerts use a separate additive alert table and the same SHIELD workspace pattern for status and notes. Events retain timestamps, source labels, identifiers, and evidence references, but this prototype does not provide WORM storage, signed audit chains, a legal chain-of-custody system, or a production retention/backup policy.

The prototype authenticates SHIELD-managed accounts only. It does not authenticate Windows logon or domain credentials. Real endpoint coverage depends on local policies, SACLs, OS permissions, the configured watch roots, and the source adapter. Directory notifications describe file names/actions; they do not see every transfer made by Windows applications. The agent does not collect passwords, private messages, screenshots, keystrokes, file contents, or unrestricted command lines. Microsoft 365/SharePoint/OneDrive and network-share integrations are not active.

File classification is trusted only when configured in SHIELD's server-side resource map. Destination type is compared with configured trusted domains. Off-hours alerts use a fixed UTC window because no employee work schedule is connected. These rules can miss events or raise false leads; investigators should validate source telemetry and policy context.

Before handling real evidence, deploy HTTPS, configure SMTP MFA and a persistent secret, use a secured database with access controls and backups, set retention and administrator review policies, enable and validate required Windows auditing, rotate/revoke endpoint tokens appropriately, and implement the enterprise adapters shown as unconfigured. The SHIELD prototype does not claim a Microsoft identity or tenant integration until one is installed and tested.

