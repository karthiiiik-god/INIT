"""Append-only checksums for endpoint evidence. Hash chaining is tamper-evident, not WORM storage."""
from datetime import datetime
import hashlib
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import EndpointEvent, EndpointEventIntegrity


GENESIS_HASH = "0" * 64


def event_payload(event: EndpointEvent) -> dict:
    return {
        "event_id": event.event_id,
        "employee_id": event.employee_id,
        "device_id": event.device_id,
        "session_id": event.session_id,
        "event_type": event.event_type,
        "resource_identifier": event.resource_identifier,
        "action": event.action,
        "event_timestamp": event.event_timestamp.isoformat(timespec="microseconds"),
        "received_at": event.received_at.isoformat(timespec="microseconds"),
        "source": event.source,
        "source_mode": event.source_mode,
        "result": event.result,
        "metadata_json": event.metadata_json,
    }


def payload_digest(event: EndpointEvent) -> str:
    canonical = json.dumps(event_payload(event), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_event_integrity(db: Session, event: EndpointEvent) -> EndpointEventIntegrity:
    existing_sequence = db.scalar(select(EndpointEventIntegrity.sequence).where(EndpointEventIntegrity.event_id == event.event_id))
    if existing_sequence is not None:
        return db.get(EndpointEventIntegrity, existing_sequence)
    previous = db.scalar(select(EndpointEventIntegrity.chain_sha256).order_by(EndpointEventIntegrity.sequence.desc()).limit(1)) or GENESIS_HASH
    digest = payload_digest(event)
    record = EndpointEventIntegrity(
        event_id=event.event_id,
        payload_sha256=digest,
        previous_chain_sha256=previous,
        chain_sha256=hashlib.sha256(f"{previous}:{digest}".encode("ascii")).hexdigest(),
        created_at=datetime.utcnow(),
    )
    db.add(record)
    db.flush()
    return record


def backfill_event_integrity(db: Session) -> int:
    statement = select(EndpointEvent).outerjoin(
        EndpointEventIntegrity, EndpointEventIntegrity.event_id == EndpointEvent.event_id,
    ).where(EndpointEventIntegrity.event_id.is_(None)).order_by(EndpointEvent.received_at, EndpointEvent.event_id)
    events = list(db.scalars(statement))
    for event in events:
        append_event_integrity(db, event)
    db.commit()
    return len(events)


def verify_event_integrity(db: Session) -> dict:
    records = list(db.scalars(select(EndpointEventIntegrity).order_by(EndpointEventIntegrity.sequence)))
    previous = GENESIS_HASH
    for record in records:
        event = db.get(EndpointEvent, record.event_id)
        if event is None:
            return {"valid": False, "checked_events": record.sequence - 1, "first_invalid_event_id": record.event_id, "reason": "EVENT_MISSING"}
        digest = payload_digest(event)
        expected_chain = hashlib.sha256(f"{previous}:{digest}".encode("ascii")).hexdigest()
        if record.previous_chain_sha256 != previous or record.payload_sha256 != digest or record.chain_sha256 != expected_chain:
            return {"valid": False, "checked_events": record.sequence - 1, "first_invalid_event_id": record.event_id, "reason": "HASH_OR_CHAIN_MISMATCH"}
        previous = record.chain_sha256
    missing = db.scalar(select(EndpointEvent.event_id).outerjoin(
        EndpointEventIntegrity, EndpointEventIntegrity.event_id == EndpointEvent.event_id,
    ).where(EndpointEventIntegrity.event_id.is_(None)).limit(1))
    if missing:
        return {"valid": False, "checked_events": len(records), "first_invalid_event_id": missing, "reason": "INTEGRITY_RECORD_MISSING"}
    return {"valid": True, "checked_events": len(records), "first_invalid_event_id": None, "reason": "OK"}
