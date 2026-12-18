"""Explainable server-side endpoint and authentication event rules."""
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuthEvent, EndpointEvent, FileSharingEvent, ResourceDepartmentAccess, SecurityAlert, SecurityAlertHistory
from app.services.endpoint_policy import classify_resource


SENSITIVE_CLASSIFICATIONS = {"CONFIDENTIAL", "HIGHLY_CONFIDENTIAL", "RESTRICTED"}


def _fingerprint(rule: str, employee_id: str, key: str) -> str:
    return hashlib.sha256(f"{rule}|{employee_id}|{key}".encode("utf-8")).hexdigest()


def _add_alert(db: Session, *, rule: str, employee_id: str, title: str, severity: str, score: int,
               explanation: str, event: EndpointEvent | None = None, evidence: list | None = None,
               bucket: str | None = None, alert_timestamp: datetime | None = None) -> None:
    key = bucket or (event.event_id if event else datetime.utcnow().isoformat(timespec="minutes"))
    fingerprint = _fingerprint(rule, employee_id, key)
    if db.scalar(select(SecurityAlert.id).where(SecurityAlert.fingerprint == fingerprint)) is not None:
        return
    alert = SecurityAlert(
        id=str(uuid.uuid4()),
        fingerprint=fingerprint,
        employee_id=employee_id,
        device_id=event.device_id if event else None,
        session_id=event.session_id if event else None,
        event_id=event.event_id if event else None,
        alert_type=rule,
        title=title,
        severity=severity,
        risk_score=score,
        explanation=explanation,
        evidence_json=json.dumps(evidence or ([{"event_id": event.event_id, "timestamp": event.event_timestamp.isoformat(), "source": event.source}] if event else [])),
        status="OPEN",
        created_at=alert_timestamp or (event.event_timestamp if event else datetime.utcnow()),
        updated_at=alert_timestamp or (event.event_timestamp if event else datetime.utcnow()),
    )
    db.add(alert)
    db.flush()
    db.add(SecurityAlertHistory(
        alert_id=alert.id, actor_employee_id="SYSTEM", action="CREATED", new_status="OPEN",
        detail=rule, created_at=alert.created_at,
    ))
    db.flush()


def _event_evidence(rows: list[EndpointEvent]) -> list[dict]:
    return [{"event_id": row.event_id, "event_type": row.event_type, "resource_identifier": row.resource_identifier,
             "timestamp": row.event_timestamp.isoformat(), "action": row.action, "source": row.source} for row in rows[-12:]]


def evaluate_endpoint_event(db: Session, event: EndpointEvent) -> None:
    stamp = event.event_timestamp
    hour_start = stamp.replace(minute=0, second=0, microsecond=0)
    hour_bucket = hour_start.strftime("%Y%m%d%H")
    classification = classify_resource(db, event.resource_identifier)

    if event.event_type == "ACCESS_DENIED" or event.result == "DENIED":
        _add_alert(db, rule="UNAUTHORIZED_ACCESS_ATTEMPT", employee_id=event.employee_id,
                   title="Unauthorized resource access attempt", severity="HIGH", score=82,
                   explanation="The authenticated device reported a denied resource access. Review the resource, user session, and source event before drawing a conclusion.", event=event)

    if event.event_type == "SESSION_LOGIN" and (stamp.hour >= 22 or stamp.hour < 6):
        _add_alert(db, rule="UNUSUAL_LOGIN_ACTIVITY", employee_id=event.employee_id,
                   title="Login outside configured business hours", severity="MEDIUM", score=55,
                   explanation="A session login was recorded between 22:00 and 06:00 UTC. The prototype has no employee work schedule, so validate expected hours.", event=event)

    if event.event_type == "FILE_ACCESS" and classification in SENSITIVE_CLASSIFICATIONS and (stamp.hour >= 22 or stamp.hour < 6):
        _add_alert(db, rule="UNUSUAL_SENSITIVE_ACCESS", employee_id=event.employee_id,
                   title="Sensitive resource accessed after hours", severity="HIGH", score=78,
                   explanation=f"The resource is server-classified {classification} and was accessed between 22:00 and 06:00 UTC. Validate the user schedule and source telemetry.", event=event)

    if event.event_type == "FILE_ACCESS" and classification in {"HIGHLY_CONFIDENTIAL", "RESTRICTED"}:
        start = stamp - timedelta(minutes=60)
        rows = list(db.scalars(select(EndpointEvent).where(
            EndpointEvent.employee_id == event.employee_id,
            EndpointEvent.event_type == "FILE_ACCESS",
            EndpointEvent.resource_identifier == event.resource_identifier,
            EndpointEvent.event_timestamp >= start,
            EndpointEvent.event_timestamp <= stamp,
        ).order_by(EndpointEvent.event_timestamp)))
        if len(rows) >= 3:
            _add_alert(db, rule="REPEATED_RESTRICTED_ACCESS", employee_id=event.employee_id,
                       title="Repeated access to a restricted resource", severity="HIGH", score=80,
                       explanation=f"The same server-classified restricted resource was accessed {len(rows)} times in 60 minutes.", event=event,
                       evidence=_event_evidence(rows), bucket=f"{event.resource_identifier}|{hour_bucket}")

    if event.event_type in {"FILE_ACCESS", "FILE_CREATE"} and "DOWNLOAD" in event.action.upper() and classification in SENSITIVE_CLASSIFICATIONS:
        start = stamp - timedelta(minutes=60)
        rows = list(db.scalars(select(EndpointEvent).where(
            EndpointEvent.employee_id == event.employee_id,
            EndpointEvent.action.ilike("%download%"),
            EndpointEvent.event_timestamp >= start,
            EndpointEvent.event_timestamp <= stamp,
        ).order_by(EndpointEvent.event_timestamp)))
        sensitive = [row for row in rows if classify_resource(db, row.resource_identifier) in SENSITIVE_CLASSIFICATIONS]
        if len(sensitive) >= 5:
            _add_alert(db, rule="BULK_CONFIDENTIAL_DOWNLOAD", employee_id=event.employee_id,
                       title="Bulk confidential download activity", severity="CRITICAL", score=95,
                       explanation=f"At least {len(sensitive)} downloads of server-classified confidential or restricted resources occurred in 60 minutes.", event=event,
                       evidence=_event_evidence(sensitive), bucket=hour_bucket)

    if event.event_type == "FILE_ACCESS":
        allowed_departments = list(db.scalars(select(ResourceDepartmentAccess.department).where(
            ResourceDepartmentAccess.resource_identifier == event.resource_identifier,
        )))
        employee_department = (event.employee.department or "").casefold()
        if allowed_departments and employee_department not in {item.casefold() for item in allowed_departments}:
            _add_alert(db, rule="CROSS_DEPARTMENT_RESOURCE_ACCESS", employee_id=event.employee_id,
                       title="Resource accessed outside its configured department", severity="HIGH", score=80,
                       explanation=f"The resource policy allows departments {', '.join(allowed_departments)}; the managed identity belongs to {event.employee.department}. This is a policy mismatch to review, not a conclusion about intent.",
                       event=event, bucket=f"{event.resource_identifier}|{hour_bucket}")

    if event.event_type == "NETWORK_CONNECTION":
        try:
            external = ipaddress.ip_address(event.resource_identifier).is_global
        except ValueError:
            external = False
        if external:
            start = stamp - timedelta(minutes=60)
            prior = list(db.scalars(select(EndpointEvent).where(
                EndpointEvent.employee_id == event.employee_id,
                EndpointEvent.event_type.in_(("FILE_ACCESS", "FILE_CREATE")),
                EndpointEvent.event_timestamp >= start,
                EndpointEvent.event_timestamp <= stamp,
            ).order_by(EndpointEvent.event_timestamp)))
            sensitive = [row for row in prior if classify_resource(db, row.resource_identifier) in SENSITIVE_CLASSIFICATIONS]
            if len(sensitive) >= 5:
                evidence = (_event_evidence(sensitive) + _event_evidence([event]))[-12:]
                _add_alert(db, rule="SENSITIVE_ACTIVITY_WITH_EXTERNAL_CONNECTION", employee_id=event.employee_id,
                           title="Sensitive file activity near an external network connection", severity="HIGH", score=82,
                           explanation=f"At least {len(sensitive)} accesses to server-classified sensitive resources occurred in the hour before a configured process connected to public IP {event.resource_identifier}. SHIELD collected connection metadata only; it did not observe file transfer contents or confirm data exfiltration.",
                           event=event, evidence=evidence, bucket=f"{event.employee_id}|{hour_bucket}")

    if event.event_type == "FILE_SHARE":
        share = db.get(FileSharingEvent, event.event_id)
        if share and share.file_classification in {"CONFIDENTIAL", "RESTRICTED"} and (share.destination_type == "EXTERNAL" or share.permission_status in {"DENIED", "REQUIRES_APPROVAL"}):
            _add_alert(db, rule="SUSPICIOUS_FILE_SHARING", employee_id=event.employee_id,
                       title="Sensitive file shared outside trusted destinations", severity="CRITICAL" if share.file_classification == "RESTRICTED" else "HIGH",
                       score=96 if share.file_classification == "RESTRICTED" else 84,
                       explanation=f"Server classification is {share.file_classification}; destination is {share.destination_type.lower()} and permission status is {share.permission_status.lower()}. Destination trust is checked against configured company domains.", event=event)

    if event.event_type == "REMOVABLE_MEDIA" and event.result in {"CONNECTED", "SUCCESS"}:
        _add_alert(db, rule="REMOVABLE_MEDIA_ACTIVITY", employee_id=event.employee_id,
                   title="Removable media connection recorded", severity="MEDIUM", score=50,
                   explanation="A configured endpoint collector reported removable media activity. The prototype has no device allowlist; validate authorization and related file events.", event=event)


def evaluate_auth_failure(db: Session, event: AuthEvent) -> None:
    if not event.employee_id or event.outcome != "FAILURE" or event.reason_code != "INVALID_CREDENTIALS":
        return
    stamp = event.created_at
    rows = list(db.scalars(select(AuthEvent).where(
        AuthEvent.employee_id == event.employee_id,
        AuthEvent.event_type == "PASSWORD_CHECK",
        AuthEvent.outcome == "FAILURE",
        AuthEvent.reason_code == "INVALID_CREDENTIALS",
        AuthEvent.created_at >= stamp - timedelta(minutes=15),
        AuthEvent.created_at <= stamp,
    ).order_by(AuthEvent.created_at)))
    if len(rows) >= 5:
        employee_id = event.employee_id
        _add_alert(db, rule="MULTIPLE_FAILED_AUTHENTICATIONS", employee_id=employee_id,
                   title="Multiple failed sign-in attempts", severity="HIGH", score=82,
                   explanation=f"At least {len(rows)} failed password checks for this employee were recorded in 15 minutes. SHIELD account lockout is also active.",
                   evidence=[{"event_type": row.event_type, "outcome": row.outcome, "timestamp": row.created_at.isoformat(), "reason_code": row.reason_code} for row in rows[-12:]],
                   bucket=stamp.strftime("%Y%m%d%H%M"))

    recent_files = list(db.scalars(select(EndpointEvent).where(
        EndpointEvent.employee_id == event.employee_id,
        EndpointEvent.event_type.in_(("FILE_ACCESS", "FILE_CREATE")),
        EndpointEvent.event_timestamp >= stamp - timedelta(hours=1),
        EndpointEvent.event_timestamp <= stamp,
    ).order_by(EndpointEvent.event_timestamp)))
    sensitive_files = [row for row in recent_files if classify_resource(db, row.resource_identifier) in SENSITIVE_CLASSIFICATIONS]
    if len(sensitive_files) >= 5:
        _add_alert(db, rule="SENSITIVE_BULK_ACTIVITY_BEFORE_AUTH_RISK", employee_id=event.employee_id,
                   title="Sensitive file activity preceded unusual account activity", severity="HIGH", score=84,
                   explanation=f"At least {len(sensitive_files)} events involving server-classified sensitive resources occurred in the hour before a failed password check. This temporal correlation is an investigative lead, not proof that the file activity was unauthorized.",
                   event=sensitive_files[-1],
                   evidence=_event_evidence(sensitive_files) + [{"event_id": f"auth:{event.id}", "event_type": event.event_type, "timestamp": stamp.isoformat(), "source": "SHIELD_AUTH", "reason_code": event.reason_code}],
                   bucket=f"{event.employee_id}|{stamp.strftime('%Y%m%d%H%M')}", alert_timestamp=stamp)
