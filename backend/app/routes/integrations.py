import os
import platform

from fastapi import APIRouter, Depends

from app.integrations.contracts import IntegrationStatus
from app.security.authorization import AuthContext, require_permission


router = APIRouter(prefix="/api")


@router.get("/integrations/status")
def integration_status(_actor: AuthContext = Depends(require_permission("device:manage"))):
    identity_mode = os.getenv("SHIELD_IDENTITY_PROVIDER", "prototype").strip().casefold()
    otp_mode = os.getenv("SHIELD_OTP_MODE", "demo").strip().casefold()
    items = [
        IntegrationStatus("SHIELD managed identity", "ACTIVE" if identity_mode == "prototype" else "NOT_CONFIGURED", "SIMULATED", "Local SHIELD accounts, Argon2id password hashes, email OTP, and role checks."),
        IntegrationStatus("Microsoft Active Directory", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "Provider contract is defined; no domain bind or Windows credential validation is performed."),
        IntegrationStatus("Microsoft Entra ID", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "Provider contract is defined; no tenant, OAuth, or Graph authentication is configured."),
        IntegrationStatus("Email OTP", "ACTIVE" if otp_mode == "smtp" else "LOCAL_MAILBOX", "SMTP" if otp_mode == "smtp" else "LOCAL_DEVELOPMENT_MAILBOX", "SMTP sends email codes. Local development writes a short-lived message to the private dev mailbox folder; the OTP is never returned by the API or written to application logs."),
        IntegrationStatus("Windows Security Event Log", "AGENT_OPTIONAL", "WINDOWS_AGENT", "Agent queries file-access events 4663/4656 and filters to the current user and configured folders; policy and SACLs are required."),
        IntegrationStatus("Windows folder notifications", "AGENT_OPTIONAL", "WINDOWS_AGENT", "Watchdog uses Windows directory change notifications for configured folders and collects file names/actions only."),
        IntegrationStatus("Allowlisted process and network metadata", "AGENT_OPTIONAL", "WINDOWS_AGENT", "Process starts and remote connection metadata can be collected only for explicitly configured process allowlists; no command lines or traffic contents are captured."),
        IntegrationStatus("Sysmon", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "No Sysmon subscription or event mapping is active."),
        IntegrationStatus("Windows Event Forwarding", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "No Windows Event Forwarding collector is active."),
        IntegrationStatus("Microsoft 365 / SharePoint / OneDrive", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "Only simulated sharing events are currently accepted."),
        IntegrationStatus("Database audit logs", "NOT_CONFIGURED", "REAL_INTEGRATION_REQUIRED", "No external database audit-log source is connected."),
        IntegrationStatus("API host platform", platform.system().upper(), "HOST_INFORMATION", "This reports the SHIELD API host OS, not a company-domain join state."),
    ]
    return {"items": [item.__dict__ for item in items]}
