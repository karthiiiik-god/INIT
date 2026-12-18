"""Managed devices, secure endpoint ingestion, simulated sharing, alerts, and timelines."""
from datetime import datetime, timedelta
import json
import os
import secrets
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import (
    ActivityLog, AuthEvent, AuthSession, AuthSessionDevice, EmailAnalysis, EmailRecord,
    EndpointEvent, FileSharingEvent, ForensicSession, IdentityAccessRequest,
    IdentityEmployee, Incident, ManagedDevice, ResourceClassification, ResourceDepartmentAccess,
    SecurityAlert, SecurityAlertHistory, SecurityAlertNote, TrustedDomain,
)
from app.schemas.endpoint import (
    AlertNoteCreate, AlertStatusUpdate, DeviceDecision, EndpointEventBatch, EndpointEventInput,
    ManagedDeviceCreate, ResourceClassificationUpsert,
)
from app.schemas.identity import DeviceEnrollmentRequest
from app.security.authorization import AuthContext, require_any_permission, require_current_user, require_permission
from app.security.tokens import hash_session_token
from app.services.endpoint_detection import evaluate_endpoint_event
from app.services.endpoint_policy import classify_destination, classify_resource
from app.services.evidence_integrity import append_event_integrity, verify_event_integrity


router = APIRouter(prefix="/api")
ALERT_STATUSES = ("OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE")
DEMO_CLASSIFICATIONS = (
    ("Demo/QuarterlyForecast.xlsx", "CONFIDENTIAL"),
    ("Demo/CustomerExport.csv", "RESTRICTED"),
    ("Demo/OfficePolicy.pdf", "INTERNAL"),
    ("Demo/TeamHandbook.pdf", "PUBLIC"),
)


def seed_endpoint_reference_data(db: Session) -> None:
    for resource, classification in DEMO_CLASSIFICATIONS:
        if db.get(ResourceClassification, resource) is None:
            db.add(ResourceClassification(resource_identifier=resource, classification=classification, is_active=True, is_demo=True))
    db.commit()


def _event_source_mode(device: ManagedDevice, event: EndpointEventInput, from_agent: bool) -> None:
    if from_agent and (device.source_mode != "WINDOWS_AGENT" or event.source == "SIMULATED_UI"):
        raise HTTPException(status_code=403, detail="This device is not enabled for Windows agent ingestion.")
    if not from_agent and (device.source_mode != "SIMULATED" or event.source != "SIMULATED_UI"):
        raise HTTPException(status_code=400, detail="Simulated events require a simulated device and source.")
    if from_agent and event.event_type == "FILE_SHARE":
        raise HTTPException(status_code=422, detail="Real sharing connectors are not configured. Submit a simulated sharing event.")


def _check_transport(request: Request) -> None:
    if os.getenv("SHIELD_ENV", "development").casefold() == "production" and request.url.scheme != "https":
        raise HTTPException(status_code=400, detail="Endpoint ingestion requires HTTPS in production.")


def _device_from_token(token: str, request: Request, db: Session) -> ManagedDevice:
    _check_transport(request)
    if not token or len(token) > 256:
        raise HTTPException(status_code=401, detail="Device authentication required.")
    device = db.scalar(select(ManagedDevice).options(joinedload(ManagedDevice.employee)).where(ManagedDevice.token_hash == hash_session_token(token)))
    if device is None or device.status != "ACTIVE" or device.revoked_at is not None or device.employee.account_status != "ACTIVE":
        raise HTTPException(status_code=401, detail="Device authentication failed.")
    return device


def _session_for_event(db: Session, device: ManagedDevice, event: EndpointEventInput, mode: str) -> ForensicSession:
    session = db.get(ForensicSession, event.session_id)
    stamp = event.event_timestamp
    if session is not None:
        if session.employee_id != device.employee_id or session.device_id != device.id:
            raise HTTPException(status_code=403, detail="Session does not belong to this managed device.")
        if session.ended_at and stamp > session.ended_at:
            raise HTTPException(status_code=409, detail="The event timestamp is after the recorded session end.")
        if event.event_type == "SESSION_LOGIN" and session.status == "ACTIVE":
            raise HTTPException(status_code=409, detail="This session ID already has an active login event.")
    else:
        session = ForensicSession(
            id=event.session_id, employee_id=device.employee_id, device_id=device.id,
            started_at=stamp, last_seen_at=stamp, ended_at=stamp if event.event_type == "SESSION_LOGOUT" else None,
            status="ENDED" if event.event_type == "SESSION_LOGOUT" else "ACTIVE",
            source_mode=mode, provenance="OBSERVED" if event.event_type == "SESSION_LOGIN" else "INFERRED",
        )
        db.add(session)
        db.flush()
    if event.event_type == "SESSION_LOGOUT":
        session.ended_at = stamp
        session.status = "ENDED"
    if stamp > session.last_seen_at:
        session.last_seen_at = stamp
    return session


def _store_event(db: Session, device: ManagedDevice, event: EndpointEventInput, mode: str) -> EndpointEvent:
    source = "SIMULATED_UI" if mode == "SIMULATED" else event.source
    session = _session_for_event(db, device, event, mode)
    row = EndpointEvent(
        event_id=event.event_id, employee_id=device.employee_id, device_id=device.id,
        session_id=session.id, event_type=event.event_type, resource_identifier=event.resource_identifier,
        action=event.action, event_timestamp=event.event_timestamp, received_at=datetime.utcnow(),
        source=source, source_mode=mode, result=event.result,
        metadata_json=json.dumps(event.metadata, sort_keys=True, separators=(",", ":")),
    )
    db.add(row)
    db.flush()
    append_event_integrity(db, row)
    if event.event_type == "FILE_SHARE":
        classification = classify_resource(db, event.resource_identifier)
        destination_type = classify_destination(db, event.sharing_destination)
        db.add(FileSharingEvent(
            event_id=event.event_id, employee_id=device.employee_id, device_id=device.id,
            session_id=session.id, resource_identifier=event.resource_identifier,
            file_classification=classification, sharing_destination=event.sharing_destination,
            destination_type=destination_type, permission_status=event.permission_status,
            event_timestamp=event.event_timestamp, result=event.result, source_mode=mode,
        ))
        db.flush()
    if event.event_type == "SESSION_LOGIN" and session.provenance == "INFERRED":
        session.provenance = "OBSERVED"
        session.started_at = event.event_timestamp
    evaluate_endpoint_event(db, row)
    device.last_seen_at = datetime.utcnow()
    return row


def _device_dict(row: ManagedDevice) -> dict:
    online = row.status == "ACTIVE" and row.last_seen_at is not None and row.last_seen_at >= datetime.utcnow() - timedelta(minutes=3)
    return {
        "id": row.id, "employee_id": row.employee_id,
        "employee_name": row.employee.full_name if row.employee else "",
        "device_name": row.device_name, "platform": row.platform, "status": row.status,
        "source_mode": row.source_mode, "agent_version": row.agent_version,
        "created_at": row.created_at.isoformat() + "Z",
        "last_seen_at": row.last_seen_at.isoformat() + "Z" if row.last_seen_at else None,
        "last_sync_at": row.last_seen_at.isoformat() + "Z" if row.last_seen_at else None,
        "health": "PENDING" if row.status == "PENDING" else ("ONLINE" if online else "OFFLINE"),
    }


def _audit_admin_action(db: Session, actor: AuthContext, event_type: str, reason_code: str) -> None:
    db.add(AuthEvent(user_id=actor.user.id, employee_id=actor.employee.employee_id,
                     event_type=event_type, outcome="SUCCESS", reason_code=reason_code,
                     created_at=datetime.utcnow()))


def _alert_dict(row: SecurityAlert, include_notes: bool = False) -> dict:
    result = {
        "id": row.id, "employee_id": row.employee_id,
        "employee_name": row.employee.full_name if row.employee else row.employee_id,
        "device_id": row.device_id, "session_id": row.session_id, "event_id": row.event_id,
        "alert_type": row.alert_type, "title": row.title, "severity": row.severity,
        "risk_score": row.risk_score, "explanation": row.explanation,
        "evidence": json.loads(row.evidence_json), "status": row.status,
        "created_at": row.created_at.isoformat() + "Z", "updated_at": row.updated_at.isoformat() + "Z",
    }
    if include_notes:
        result["notes"] = [{"id": note.id, "author_employee_id": note.author_employee_id, "note": note.note, "created_at": note.created_at.isoformat() + "Z"} for note in sorted(row.notes, key=lambda item: item.created_at)]
    return result


@router.post("/admin/devices", status_code=status.HTTP_201_CREATED)
def create_device(payload: ManagedDeviceCreate, actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    employee = db.get(IdentityEmployee, payload.employee_id)
    if employee is None:
        raise HTTPException(status_code=404, detail="Managed employee identity not found.")
    token = secrets.token_urlsafe(40)
    device = ManagedDevice(
        id=str(uuid.uuid4()), employee_id=employee.employee_id, device_name=payload.device_name,
        platform=payload.platform, status="ACTIVE", source_mode=payload.source_mode,
        token_hash=hash_session_token(token), agent_version="",
    )
    db.add(device)
    _audit_admin_action(db, actor, "DEVICE_REGISTER", payload.source_mode)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="This employee already has a device with that name.") from exc
    return {"device": _device_dict(device), "device_token": token, "token_notice": "Copy this token now. SHIELD stores only its keyed hash and cannot show it again."}


@router.post("/employee/devices/request", status_code=status.HTTP_202_ACCEPTED)
def request_device_enrollment(payload: DeviceEnrollmentRequest, request: Request, context: AuthContext = Depends(require_current_user), db: Session = Depends(get_db)):
    existing = db.scalar(select(ManagedDevice.id).where(
        ManagedDevice.employee_id == context.employee.employee_id,
        ManagedDevice.device_name == payload.device_name,
        ManagedDevice.status.in_(["PENDING", "ACTIVE"]),
    ).limit(1))
    if existing:
        raise HTTPException(status_code=409, detail="A device with this name is already registered or awaiting review.")
    device = ManagedDevice(
        id=str(uuid.uuid4()), employee_id=context.employee.employee_id,
        device_name=payload.device_name, platform="WINDOWS", status="PENDING",
        source_mode="WINDOWS_AGENT",
    )
    db.add(device)
    db.add(AuthEvent(
        user_id=context.user.id, employee_id=context.employee.employee_id,
        event_type="DEVICE_ENROLLMENT_REQUEST", outcome="PENDING", reason_code="EMPLOYEE_REQUESTED",
        created_at=datetime.utcnow(),
    ))
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A device with this name is already registered.") from exc
    return {"device": _device_dict(device), "message": "Device enrollment is waiting for administrator approval."}


@router.get("/admin/devices")
def list_devices(status_filter: str = "", _actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    statement = select(ManagedDevice).options(joinedload(ManagedDevice.employee)).order_by(ManagedDevice.created_at.desc())
    if status_filter.strip():
        statement = statement.where(ManagedDevice.status == status_filter.strip().upper())
    rows = list(db.scalars(statement))
    return {"items": [_device_dict(row) for row in rows], "total": len(rows)}


@router.post("/admin/devices/{device_id}/approve")
def approve_device(device_id: str, request: Request, actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    device = db.get(ManagedDevice, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    if device.status != "PENDING":
        raise HTTPException(status_code=409, detail="Only pending devices can be approved.")
    employee = db.get(IdentityEmployee, device.employee_id)
    if employee is None or employee.account_status != "ACTIVE":
        raise HTTPException(status_code=409, detail="The employee account must be active before approving this device.")
    token = None
    if device.source_mode == "WINDOWS_AGENT":
        token = secrets.token_urlsafe(40)
        device.token_hash = hash_session_token(token)
    device.status = "ACTIVE"
    device.revoked_at = None
    _audit_admin_action(db, actor, "DEVICE_APPROVE", device.source_mode)
    db.commit()
    result = {"device": _device_dict(device)}
    if token:
        result["device_token"] = token
        result["token_notice"] = "Copy this token now. SHIELD stores only its hash and cannot show it again."
    return result


@router.post("/admin/devices/{device_id}/reject")
def reject_device(device_id: str, payload: DeviceDecision, request: Request, actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    device = db.get(ManagedDevice, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    if device.status != "PENDING":
        raise HTTPException(status_code=409, detail="Only pending devices can be rejected.")
    device.status = "REJECTED"
    device.revoked_at = datetime.utcnow()
    _audit_admin_action(db, actor, "DEVICE_REJECT", payload.reason or "ADMIN_REJECTED")
    db.commit()
    return {"device_id": device.id, "status": device.status}


@router.get("/endpoint/devices", dependencies=[Depends(require_permission("endpoint:read"))])
def list_endpoint_devices(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(ManagedDevice).options(joinedload(ManagedDevice.employee)).where(ManagedDevice.status == "ACTIVE").order_by(ManagedDevice.device_name)))
    return {"items": [_device_dict(row) for row in rows]}


@router.get("/endpoint/sessions", dependencies=[Depends(require_permission("endpoint:read"))])
def list_endpoint_sessions(employee_id: str = "", status_filter: str = "", limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    statement = select(ForensicSession).order_by(ForensicSession.started_at.desc())
    if employee_id:
        statement = statement.where(ForensicSession.employee_id == employee_id)
    if status_filter:
        statement = statement.where(ForensicSession.status == status_filter.upper())
    rows = list(db.scalars(statement.limit(limit)))
    now = datetime.utcnow()
    return {"items": [{
        "id": row.id, "employee_id": row.employee_id,
        "device_id": row.device_id, "started_at": row.started_at.isoformat() + "Z",
        "last_seen_at": row.last_seen_at.isoformat() + "Z",
        "ended_at": row.ended_at.isoformat() + "Z" if row.ended_at else None,
        "status": "STALE" if row.status == "ACTIVE" and row.last_seen_at < now - timedelta(minutes=3) else row.status,
        "source_mode": row.source_mode, "provenance": row.provenance,
    } for row in rows]}


@router.post("/admin/devices/{device_id}/revoke")
def revoke_device(device_id: str, db: Session = Depends(get_db), _actor: AuthContext = Depends(require_permission("device:manage"))):
    row = db.get(ManagedDevice, device_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Managed device not found.")
    row.status = "REVOKED"
    row.revoked_at = datetime.utcnow()
    row.token_hash = None
    linked_sessions = select(AuthSessionDevice.session_id).where(AuthSessionDevice.device_id == row.id)
    db.query(AuthSession).filter(AuthSession.id.in_(linked_sessions), AuthSession.revoked_at.is_(None)).update({AuthSession.revoked_at: datetime.utcnow()}, synchronize_session=False)
    for session in db.scalars(select(ForensicSession).where(ForensicSession.device_id == row.id, ForensicSession.status == "ACTIVE")):
        session.status = "ENDED"
        session.ended_at = datetime.utcnow()
    _audit_admin_action(db, _actor, "DEVICE_REVOKE", row.id[:36])
    db.commit()
    return {"device_id": row.id, "status": row.status}


@router.post("/endpoint/events")
def ingest_endpoint_events(
    payload: EndpointEventBatch,
    request: Request,
    db: Session = Depends(get_db),
    device_token: str = Header(default="", alias="X-SHIELD-Device-Token"),
):
    device = _device_from_token(device_token, request, db)
    accepted = 0
    duplicates = 0
    seen: set[str] = set()
    now = datetime.utcnow()
    for event in payload.events:
        if event.event_id in seen or db.get(EndpointEvent, event.event_id) is not None:
            duplicates += 1
            continue
        seen.add(event.event_id)
        if event.employee_id != device.employee_id or event.device_id != device.id:
            raise HTTPException(status_code=403, detail="Event employee/device does not match the authenticated registration.")
        if event.event_timestamp > now + timedelta(minutes=5):
            raise HTTPException(status_code=422, detail="Event timestamp is too far in the future.")
        _event_source_mode(device, event, from_agent=True)
        _store_event(db, device, event, device.source_mode)
        accepted += 1
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An event in this batch conflicts with previously ingested evidence.") from exc
    return {"device_id": device.id, "accepted": accepted, "duplicates": duplicates}


@router.post("/simulated/events")
def ingest_simulated_event(payload: EndpointEventInput, actor: AuthContext = Depends(require_permission("endpoint:simulate")), db: Session = Depends(get_db)):
    device = db.scalar(select(ManagedDevice).where(ManagedDevice.id == payload.device_id).options(joinedload(ManagedDevice.employee)))
    if device is None or device.status != "ACTIVE" or device.source_mode != "SIMULATED" or device.revoked_at:
        raise HTTPException(status_code=404, detail="Active simulated device not found.")
    if payload.employee_id != device.employee_id:
        raise HTTPException(status_code=403, detail="Event employee does not match the registered device owner.")
    if payload.event_timestamp > datetime.utcnow() + timedelta(minutes=5):
        raise HTTPException(status_code=422, detail="Event timestamp is too far in the future.")
    if db.get(EndpointEvent, payload.event_id) is not None:
        return {"event_id": payload.event_id, "accepted": False, "duplicate": True}
    _event_source_mode(device, payload, from_agent=False)
    row = _store_event(db, device, payload, "SIMULATED")
    db.commit()
    return {"event_id": row.event_id, "accepted": True, "duplicate": False}


@router.get("/endpoint/events", dependencies=[Depends(require_permission("endpoint:read"))])
def list_endpoint_events(
    employee_id: str = "", event_type: str = "", limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0), db: Session = Depends(get_db),
):
    statement = select(EndpointEvent).order_by(EndpointEvent.event_timestamp.desc(), EndpointEvent.received_at.desc())
    if employee_id:
        statement = statement.where(EndpointEvent.employee_id == employee_id)
    if event_type:
        statement = statement.where(EndpointEvent.event_type == event_type.upper())
    else:
        statement = statement.where(EndpointEvent.event_type != "SESSION_HEARTBEAT")
    rows = list(db.scalars(statement.offset(offset).limit(limit)))
    return {"items": [{
        "event_id": row.event_id, "employee_id": row.employee_id, "device_id": row.device_id,
        "session_id": row.session_id, "event_type": row.event_type,
        "resource_identifier": row.resource_identifier, "action": row.action,
        "event_timestamp": row.event_timestamp.isoformat() + "Z", "source": row.source,
        "source_mode": row.source_mode, "result": row.result,
    } for row in rows]}


@router.get("/admin/classifications")
def list_classifications(_actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    rows = db.scalars(select(ResourceClassification).where(ResourceClassification.is_active.is_(True)).order_by(ResourceClassification.resource_identifier))
    return {"items": [{
        "resource_identifier": row.resource_identifier, "classification": row.classification, "is_demo": row.is_demo,
        "allowed_departments": list(db.scalars(select(ResourceDepartmentAccess.department).where(ResourceDepartmentAccess.resource_identifier == row.resource_identifier).order_by(ResourceDepartmentAccess.department))),
    } for row in rows]}


@router.post("/admin/classifications")
def upsert_classification(payload: ResourceClassificationUpsert, _actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    row = db.get(ResourceClassification, payload.resource_identifier)
    if row is None:
        row = ResourceClassification(resource_identifier=payload.resource_identifier, classification=payload.classification, is_active=True, is_demo=False)
        db.add(row)
    else:
        row.classification = payload.classification
        row.is_active = True
        row.is_demo = False
    for old in db.scalars(select(ResourceDepartmentAccess).where(ResourceDepartmentAccess.resource_identifier == payload.resource_identifier)):
        db.delete(old)
    db.flush()
    for department in payload.allowed_departments:
        db.add(ResourceDepartmentAccess(resource_identifier=payload.resource_identifier, department=department))
    _audit_admin_action(db, _actor, "RESOURCE_CLASSIFY", payload.classification)
    db.commit()
    return {"resource_identifier": row.resource_identifier, "classification": row.classification, "is_demo": row.is_demo, "allowed_departments": payload.allowed_departments}


@router.delete("/admin/classifications/{resource_identifier:path}")
def deactivate_classification(resource_identifier: str, _actor: AuthContext = Depends(require_permission("device:manage")), db: Session = Depends(get_db)):
    row = db.get(ResourceClassification, resource_identifier)
    if row is None or not row.is_active:
        raise HTTPException(status_code=404, detail="Resource classification not found.")
    row.is_active = False
    db.commit()
    return {"resource_identifier": row.resource_identifier, "active": False}


@router.get("/sharing/events")
def list_sharing_events(
    employee_id: str = "", limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
    _actor: AuthContext = Depends(require_any_permission("sharing:read", "sharing:finance:read")), db: Session = Depends(get_db),
):
    statement = select(FileSharingEvent).order_by(FileSharingEvent.event_timestamp.desc())
    if employee_id:
        statement = statement.where(FileSharingEvent.employee_id == employee_id)
    rows = list(db.scalars(statement.offset(offset).limit(limit)))
    return {"items": [{
        "event_id": row.event_id, "employee_id": row.employee_id, "device_id": row.device_id,
        "session_id": row.session_id, "resource_identifier": row.resource_identifier,
        "file_classification": row.file_classification, "sharing_destination": row.sharing_destination,
        "destination_type": row.destination_type, "permission_status": row.permission_status,
        "result": row.result, "source_mode": row.source_mode,
        "event_timestamp": row.event_timestamp.isoformat() + "Z",
    } for row in rows]}


@router.get("/security/alerts", dependencies=[Depends(require_permission("endpoint:read"))])
def list_security_alerts(status_filter: str = "", severity: str = "", limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), db: Session = Depends(get_db)):
    statement = select(SecurityAlert).options(joinedload(SecurityAlert.employee)).order_by(SecurityAlert.created_at.desc())
    if status_filter:
        statement = statement.where(SecurityAlert.status == status_filter.upper())
    if severity:
        statement = statement.where(SecurityAlert.severity == severity.upper())
    rows = list(db.scalars(statement.offset(offset).limit(limit)))
    return {"items": [_alert_dict(row) for row in rows]}


@router.get("/security/alerts/{alert_id}", dependencies=[Depends(require_permission("endpoint:read"))])
def security_alert_detail(alert_id: str, db: Session = Depends(get_db)):
    row = db.scalar(select(SecurityAlert).options(joinedload(SecurityAlert.employee), joinedload(SecurityAlert.notes)).where(SecurityAlert.id == alert_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    result = _alert_dict(row, include_notes=True)
    result["history"] = [{
        "actor_employee_id": item.actor_employee_id, "action": item.action,
        "previous_status": item.previous_status, "new_status": item.new_status,
        "detail": item.detail, "created_at": item.created_at.isoformat() + "Z",
    } for item in db.scalars(select(SecurityAlertHistory).where(SecurityAlertHistory.alert_id == row.id).order_by(SecurityAlertHistory.created_at, SecurityAlertHistory.id))]
    return result


@router.patch("/security/alerts/{alert_id}/status", dependencies=[Depends(require_permission("security:alerts:manage"))])
def update_security_alert_status(alert_id: str, payload: AlertStatusUpdate, context: AuthContext = Depends(require_permission("security:alerts:manage")), db: Session = Depends(get_db)):
    row = db.get(SecurityAlert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    previous = row.status
    row.status = payload.status
    row.updated_at = datetime.utcnow()
    if previous != payload.status:
        db.add(SecurityAlertNote(alert_id=row.id, author_employee_id=context.employee.employee_id,
                                 note=f"Status changed from {previous} to {payload.status}.", created_at=row.updated_at))
        db.add(SecurityAlertHistory(alert_id=row.id, actor_employee_id=context.employee.employee_id,
                                    action="STATUS_CHANGED", previous_status=previous,
                                    new_status=payload.status, created_at=row.updated_at))
    db.commit()
    return {"id": row.id, "status": row.status, "updated_at": row.updated_at.isoformat() + "Z"}


@router.post("/security/alerts/{alert_id}/notes", dependencies=[Depends(require_permission("security:alerts:manage"))])
def add_security_alert_note(alert_id: str, payload: AlertNoteCreate, context: AuthContext = Depends(require_permission("security:alerts:manage")), db: Session = Depends(get_db)):
    row = db.get(SecurityAlert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    note = SecurityAlertNote(alert_id=row.id, author_employee_id=context.employee.employee_id, note=payload.note)
    db.add(note)
    db.add(SecurityAlertHistory(alert_id=row.id, actor_employee_id=context.employee.employee_id,
                                action="NOTE_ADDED", new_status=row.status, detail=payload.note,
                                created_at=datetime.utcnow()))
    db.commit()
    db.refresh(note)
    return {"id": note.id, "note": note.note, "created_at": note.created_at.isoformat() + "Z"}


@router.get("/forensics/timeline/{employee_id}", dependencies=[Depends(require_permission("timeline:read"))])
def forensic_timeline(
    employee_id: str, session_id: str = "", limit: int = Query(default=500, ge=1, le=1000), db: Session = Depends(get_db),
):
    if db.get(IdentityEmployee, employee_id) is None:
        raise HTTPException(status_code=404, detail="Managed employee identity not found.")
    endpoint_query = select(EndpointEvent).where(EndpointEvent.employee_id == employee_id)
    if session_id:
        endpoint_query = endpoint_query.where(EndpointEvent.session_id == session_id)
    entries = []
    for row in db.scalars(endpoint_query.where(EndpointEvent.event_type != "SESSION_HEARTBEAT").limit(limit)):
        entries.append({"timestamp": row.event_timestamp.isoformat() + "Z", "kind": row.event_type, "source": row.source,
                        "source_mode": row.source_mode, "session_id": row.session_id, "device_id": row.device_id,
                        "resource_identifier": row.resource_identifier, "action": row.action, "result": row.result,
                        "evidence_ref": row.event_id})
    if not session_id:
        for row in db.scalars(select(AuthEvent).where(AuthEvent.employee_id == employee_id).order_by(AuthEvent.created_at.desc()).limit(limit)):
            entries.append({"timestamp": row.created_at.isoformat() + "Z", "kind": row.event_type, "source": "SHIELD_AUTH",
                            "source_mode": "SIMULATED_IDENTITY", "session_id": None, "device_id": None,
                            "resource_identifier": row.reason_code, "action": row.outcome, "result": row.outcome,
                            "evidence_ref": f"auth-event:{row.id}"})
        for row in db.scalars(select(ActivityLog).where(ActivityLog.employee_id == employee_id).order_by(ActivityLog.timestamp.desc()).limit(limit)):
            entries.append({"timestamp": row.timestamp.isoformat() + "Z", "kind": "CSV_ACTIVITY", "source": row.source_filename,
                            "source_mode": "UPLOADED_EVIDENCE", "session_id": None, "device_id": None,
                            "resource_identifier": row.file_name, "action": row.activity, "result": row.status,
                            "evidence_ref": f"activity:{row.id}"})
        for row in db.scalars(select(SecurityAlert).where(SecurityAlert.employee_id == employee_id).order_by(SecurityAlert.created_at.desc()).limit(limit)):
            entries.append({"timestamp": row.created_at.isoformat() + "Z", "kind": "SECURITY_ALERT", "source": "SHIELD_DETECTION",
                            "source_mode": "SERVER_DERIVED", "session_id": row.session_id, "device_id": row.device_id,
                            "resource_identifier": row.title, "action": row.alert_type, "result": row.status,
                            "evidence_ref": row.id})
    entries.sort(key=lambda item: item["timestamp"], reverse=True)
    return {"employee_id": employee_id, "session_id": session_id or None, "items": entries[:limit]}


@router.get("/forensics/integrity", dependencies=[Depends(require_permission("forensics:integrity:read"))])
def check_evidence_integrity(db: Session = Depends(get_db)):
    return verify_event_integrity(db)


@router.get("/endpoint/summary", dependencies=[Depends(require_permission("dashboard:read"))])
def endpoint_summary(db: Session = Depends(get_db)):
    now = datetime.utcnow()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    online_cutoff = now - timedelta(minutes=3)
    active_device_query = select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "ACTIVE")
    active_devices = db.scalar(active_device_query) or 0
    online_devices = db.scalar(select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "ACTIVE", ManagedDevice.last_seen_at >= online_cutoff)) or 0
    registered_employees = db.scalar(select(func.count(IdentityEmployee.employee_id))) or 0
    active_employees = db.scalar(select(func.count(IdentityEmployee.employee_id)).where(IdentityEmployee.account_status == "ACTIVE")) or 0
    endpoint_total = db.scalar(select(func.count(EndpointEvent.event_id))) or 0
    auth_total = db.scalar(select(func.count(AuthEvent.id))) or 0
    activity_total = db.scalar(select(func.count(ActivityLog.id))) or 0
    email_total = db.scalar(select(func.count(EmailRecord.id))) or 0
    suspicious_email_total = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.is_suspicious.is_(True))) or 0
    critical_email_total = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.severity == "CRITICAL")) or 0
    critical_c1_total = db.scalar(select(func.count(Incident.id)).where(Incident.risk_level == "CRITICAL")) or 0
    critical_endpoint_total = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.severity == "CRITICAL")) or 0
    confidential_endpoint_access = db.scalar(select(func.count(EndpointEvent.event_id)).join(
        ResourceClassification, ResourceClassification.resource_identifier == EndpointEvent.resource_identifier,
    ).where(
        EndpointEvent.event_type == "FILE_ACCESS",
        ResourceClassification.is_active.is_(True),
        ResourceClassification.classification.in_(("CONFIDENTIAL", "HIGHLY_CONFIDENTIAL", "RESTRICTED")),
    )) or 0
    confidential_csv_access = db.scalar(select(func.count(ActivityLog.id)).where(
        ActivityLog.file_sensitivity.ilike("%confidential%") | ActivityLog.file_sensitivity.ilike("%restricted%") | ActivityLog.file_sensitivity.ilike("%highly confidential%"),
    )) or 0
    suspicious_alerts = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.status.in_(("OPEN", "UNDER INVESTIGATION")))) or 0
    open_c1_incidents = db.scalar(select(func.count(Incident.id)).where(Incident.status.in_(("OPEN", "UNDER INVESTIGATION")))) or 0
    pending_access = db.scalar(select(func.count(IdentityAccessRequest.id)).where(IdentityAccessRequest.status == "PENDING_APPROVAL")) or 0
    pending_devices = db.scalar(select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "PENDING")) or 0
    usb_total = db.scalar(select(func.count(EndpointEvent.event_id)).where(EndpointEvent.event_type == "REMOVABLE_MEDIA")) or 0
    risk_accounts = list(db.execute(
        select(SecurityAlert.employee_id, func.max(SecurityAlert.risk_score), func.count(SecurityAlert.id))
        .where(SecurityAlert.status.in_(("OPEN", "UNDER INVESTIGATION")))
        .group_by(SecurityAlert.employee_id).order_by(func.max(SecurityAlert.risk_score).desc()).limit(5)
    ))
    high_risk_employees = []
    for row in risk_accounts:
        employee = db.get(IdentityEmployee, row[0])
        top_alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.employee_id == row[0],
                SecurityAlert.status.in_(("OPEN", "UNDER INVESTIGATION")),
            ).order_by(SecurityAlert.risk_score.desc(), SecurityAlert.created_at.desc()).limit(1)
        )
        high_risk_employees.append({
            "employee_id": row[0], "employee_name": employee.full_name if employee else row[0],
            "highest_severity": top_alert.severity if top_alert else "LOW", "highest_score": row[1], "open_alerts": row[2],
        })
    return {
        "registered_employees": registered_employees,
        "active_employees": active_employees,
        "registered_devices": db.scalar(select(func.count(ManagedDevice.id)).where(ManagedDevice.status.notin_(("REVOKED", "REJECTED")))) or 0,
        "active_devices": active_devices,
        "online_devices": online_devices,
        "offline_devices": max(active_devices - online_devices, 0),
        "pending_access_requests": pending_access,
        "pending_device_approvals": pending_devices,
        "active_sessions": db.scalar(select(func.count(ForensicSession.id)).where(ForensicSession.status == "ACTIVE", ForensicSession.last_seen_at >= online_cutoff)) or 0,
        "endpoint_events_today": db.scalar(select(func.count(EndpointEvent.event_id)).where(EndpointEvent.received_at >= day_start)) or 0,
        "total_security_events": endpoint_total + auth_total + activity_total + email_total,
        "suspicious_activities": suspicious_alerts + open_c1_incidents + suspicious_email_total,
        "critical_incidents": critical_endpoint_total + critical_c1_total + critical_email_total,
        "confidential_file_access": confidential_endpoint_access + confidential_csv_access,
        "usb_activity": usb_total,
        "email_threats": suspicious_email_total,
        "high_risk_employees": high_risk_employees,
        "open_security_alerts": suspicious_alerts,
        "file_shares_today": db.scalar(select(func.count(FileSharingEvent.event_id)).where(FileSharingEvent.event_timestamp >= day_start)) or 0,
        "simulated_device_count": db.scalar(select(func.count(ManagedDevice.id)).where(ManagedDevice.status == "ACTIVE", ManagedDevice.source_mode == "SIMULATED")) or 0,
    }
