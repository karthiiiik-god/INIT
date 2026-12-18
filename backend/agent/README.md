# SHIELD Windows Endpoint Agent (Prototype)

This is a separate Python process for authorized company-managed Windows devices. It sends bounded metadata events to the SHIELD API using a per-device token. It does not read file contents, capture screenshots, record keystrokes, inspect private messages, collect passwords, or send unrestricted process command lines.

## Install

Register a managed identity, then register a device with `WINDOWS_AGENT` mode in SHIELD. Copy the one-time token and run from PowerShell on the registered Windows device:

```powershell
cd backend\agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:SHIELD_API_URL = 'https://shield.company.example/api'
$env:SHIELD_DEVICE_ID = '<registered device UUID>'
$env:SHIELD_EMPLOYEE_ID = '<registered managed employee ID>'
$env:SHIELD_WATCH_PATHS = 'C:\CompanyData\ControlledFolder'
$env:SHIELD_DEVICE_TOKEN = [System.Net.NetworkCredential]::new('', (Read-Host 'One-time device token' -AsSecureString)).Password
python -m shield_agent
```

For a local-only prototype on the same computer as Uvicorn, `SHIELD_API_URL` may be `http://127.0.0.1:8000/api`. Remote API URLs must use HTTPS. `SHIELD_WATCH_PATHS` accepts semicolon-separated existing directories. Keep the device token in the protected process environment and revoke the device in SHIELD if it is exposed.

## Collectors

- `DirectoryEventCollector`: recursively watches only the configured roots with `watchdog` and reports file create, modify, delete, and rename metadata.
- `WindowsSecurityAuditCollector`: queries Security events 4663/4656, filters to the current Windows user and configured roots, and records the resource path, process name, access mask, event record ID, and source timestamp when available.
- `OptionalProcessCollector`: reports process starts only for the `SHIELD_PROCESS_ALLOWLIST` names (default `7z.exe,robocopy.exe`); it does not read command lines.
- `RemovableMediaCollector`: reports mount discovery only when `psutil` exposes a removable partition.
- Agent process start/stop generates `SESSION_LOGIN`/`SESSION_LOGOUT` records for that agent run. A heartbeat updates session freshness; this is not a Windows or domain sign-in event.

Windows Security file access requires the relevant Audit File System policy and a matching object SACL. Security log permissions may also be required. The collector warns when access telemetry is unavailable and continues folder notifications. Folder notifications can miss events if the OS notification buffer overflows; this does not detect every transfer across all applications.

## Event delivery

Events include the registered employee/device IDs, a per-run session ID, event UUID, source, result, action, resource identifier, timestamp, and a short allowlisted metadata map. The server validates the device token, derives employee ownership from the device registration, validates fields, ignores client severity/classification, assigns the server-side resource class, deduplicates event UUIDs, and derives alerts.

The agent stores unsent event metadata in a bounded SQLite outbox at `%LOCALAPPDATA%\SHIELD\agent-outbox.sqlite3` (or at `SHIELD_AGENT_SPOOL_PATH` when configured). Failed deliveries retry with backoff; queued events survive an agent restart and are deleted only after the API acknowledges the full batch. The outbox retains up to 10,000 events. Protect the local account and disk because this queue contains event metadata, and monitor logs for a full-queue notice. A rejected/revoked device token stops sending; the queued rows are retained until the registration/token issue is resolved.

Optional connection metadata collection is disabled by default. To enable it, set `SHIELD_NETWORK_PROCESS_ALLOWLIST` to comma-separated process names (for example, `excel.exe`); the agent records matching process name, remote IP, port, and protocol. It does not record packet contents, URLs, or prove that a file was transferred. These records can provide a lead for investigator review only.
