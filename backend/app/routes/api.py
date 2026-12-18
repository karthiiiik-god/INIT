import hashlib
import io
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.detection.engine import run_detection
from app.models import ActivityLog, Employee, Incident, InvestigationNote
from app.schemas.api import NoteCreate, StatusUpdate
from app.services.serialization import incident_dict
from app.security.authorization import require_permission

router = APIRouter(prefix="/api")
REQUIRED_COLUMNS = [
    "employee_id", "employee_name", "department", "activity", "file_name",
    "file_sensitivity", "timestamp", "ip_address", "status",
]


@router.get("/health")
def health():
    return {"status": "ok", "service": "SHIELD API"}


@router.get("/sample-dataset")
def sample_dataset():
    rng = random.Random(2026)
    people = [
        ("E-1042", "Avery Morgan", "Finance"), ("E-1088", "Jordan Lee", "Engineering"),
        ("E-1103", "Samira Khan", "Legal"), ("E-1147", "Noah Patel", "People"),
        ("E-1192", "Riley Chen", "Sales"), ("E-1231", "Taylor Brooks", "Research"),
        ("E-1284", "Jamie Rivera", "Finance"), ("E-1309", "Casey Wilson", "Engineering"),
    ]
    files = [
        ("Q4_Forecast.xlsx", "Confidential"), ("Customer_Export.csv", "Restricted"),
        ("Product_Roadmap.pdf", "Confidential"), ("Office_Policies.pdf", "Internal"),
        ("Team_Handbook.pdf", "Public"), ("Access_Review.xlsx", "Restricted"),
    ]
    start = datetime.utcnow() - timedelta(days=6)
    rows = []
    for index in range(120):
        person = people[index % len(people)]
        file_name, sensitivity = files[index % len(files)]
        activity = rng.choice(["file preview", "file download", "file edit", "login", "file share"])
        status = "success"
        when = start + timedelta(minutes=index * 58 + rng.randrange(0, 20))
        if 24 <= index < 31:
            person = people[0]
            file_name, sensitivity, activity = "Q4_Forecast.xlsx", "Confidential", "file download"
            when = start + timedelta(days=1, minutes=(index - 24) * 5)
        if 68 <= index < 73:
            person = people[2]
            file_name, sensitivity, activity, status = "Restricted_Case_Files.zip", "Restricted", "restricted file access", "denied"
            when = start + timedelta(days=3, minutes=(index - 68) * 5)
        if 92 <= index < 97:
            person = people[4]
            activity, status = "login", "failed"
            when = start + timedelta(days=4, hours=1, minutes=(index - 92) * 2)
        if index == 108:
            person = people[6]
            file_name, sensitivity, activity = "Customer_Export.csv", "Restricted", "external transfer"
            when = start + timedelta(days=5, hours=3)
        if index in (100, 101, 102):
            person = people[7]
            file_name, activity = f"archive_part_{index}.zip", "file deletion"
            when = start + timedelta(days=4, hours=8, minutes=(index - 100) * 10)
        if index == 116:
            person = people[1]
            file_name, sensitivity, activity = "Product_Roadmap.pdf", "Confidential", "file preview"
            when = start + timedelta(days=5, hours=23)
        rows.append({
            "employee_id": person[0], "employee_name": person[1], "department": person[2],
            "activity": activity, "file_name": file_name, "file_sensitivity": sensitivity,
            "timestamp": when.isoformat(), "ip_address": f"10.24.{(index % 4) + 1}.{(index % 200) + 20}", "status": status,
        })
    frame = pd.DataFrame(rows, columns=REQUIRED_COLUMNS)
    content = frame.to_csv(index=False).encode("utf-8")
    return Response(content, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="shield_sample_activity_logs.csv"'})


@router.post("/uploads", dependencies=[Depends(require_permission("activity:upload"))])
async def upload_csv(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = Path(file.filename or "upload.csv").name
    if Path(filename).suffix.casefold() != ".csv":
        raise HTTPException(status_code=400, detail="Upload a CSV file.")
    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=400, detail="The uploaded CSV is empty.")
    if len(raw) > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="CSV uploads must be 20 MB or smaller.")
    try:
        frame = pd.read_csv(io.BytesIO(raw), dtype=str, keep_default_na=False)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {exc}") from exc
    frame.columns = [str(column).strip().casefold() for column in frame.columns]
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise HTTPException(status_code=400, detail={"message": "CSV is missing required columns.", "missing_columns": missing})

    inserted = 0
    duplicate_count = 0
    seen_hashes = set()
    employees = {}
    invalid_records = []
    for index, source in frame.iterrows():
        row_number = int(index) + 2
        source_record = {key: str(source[key]) for key in REQUIRED_COLUMNS}
        record = {key: value.strip() for key, value in source_record.items()}
        issues = [key for key in REQUIRED_COLUMNS if not record[key]]
        try:
            stamp = pd.to_datetime(record["timestamp"], utc=True, errors="raise")
            timestamp = stamp.to_pydatetime().replace(tzinfo=None)
        except Exception:
            timestamp = None
            issues.append("timestamp")
        if issues:
            invalid_records.append({"row": row_number, "issues": sorted(set(issues))})
            continue
        normalized = {**record, "timestamp": timestamp.isoformat(timespec="seconds")}
        digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        if digest in seen_hashes or db.scalar(select(ActivityLog.id).where(ActivityLog.record_hash == digest)) is not None:
            duplicate_count += 1
            continue
        seen_hashes.add(digest)
        employee = employees.get(record["employee_id"])
        if employee is None:
            employee = db.get(Employee, record["employee_id"])
        if employee is None:
            employee = Employee(employee_id=record["employee_id"], employee_name=record["employee_name"], department=record["department"], first_seen=timestamp, last_seen=timestamp)
            db.add(employee)
        else:
            employee.employee_name = record["employee_name"]
            employee.department = record["department"]
            employee.first_seen = min(employee.first_seen, timestamp)
            employee.last_seen = max(employee.last_seen, timestamp)
        employees[record["employee_id"]] = employee
        db.add(ActivityLog(
            employee_id=record["employee_id"], employee_name=record["employee_name"], department=record["department"],
            activity=record["activity"], file_name=record["file_name"],
            file_sensitivity=record["file_sensitivity"], timestamp=timestamp, ip_address=record["ip_address"],
            status=record["status"], source_filename=filename,
            source_record=json.dumps(source_record, ensure_ascii=False), record_hash=digest,
        ))
        inserted += 1
        if inserted % 100 == 0:
            db.flush()
    db.flush()
    incidents_created = run_detection(db) if inserted else 0
    db.commit()
    return {
        "filename": filename,
        "total_rows": len(frame),
        "valid_records": inserted,
        "duplicates_skipped": duplicate_count,
        "invalid_records": invalid_records,
        "incidents_created": incidents_created,
        "summary": f"{inserted} records stored, {incidents_created} new potential incidents detected.",
    }


@router.get("/activities", dependencies=[Depends(require_permission("activity:read"))])
def activities(
    search: str = Query(default="", max_length=160),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    statement = select(ActivityLog).order_by(ActivityLog.timestamp.desc(), ActivityLog.id.desc())
    count_statement = select(func.count(ActivityLog.id))
    if search:
        pattern = f"%{search.strip()}%"
        predicate = (
            (ActivityLog.employee_id.ilike(pattern)) | (ActivityLog.employee_name.ilike(pattern)) |
            (ActivityLog.file_name.ilike(pattern)) | (ActivityLog.activity.ilike(pattern))
        )
        statement = statement.where(predicate)
        count_statement = count_statement.where(predicate)
    rows = list(db.scalars(statement.offset(offset).limit(limit)))
    return {"items": [{
        "id": row.id, "employee_id": row.employee_id, "employee_name": row.employee_name,
        "department": row.department, "activity": row.activity, "file_name": row.file_name,
        "file_sensitivity": row.file_sensitivity, "timestamp": row.timestamp.isoformat() + "Z",
        "ip_address": row.ip_address, "status": row.status, "source_filename": row.source_filename,
    } for row in rows], "total": db.scalar(count_statement) or 0, "limit": limit, "offset": offset}


def _incident_query(search, risk_level, status):
    statement = select(Incident).options(selectinload(Incident.employee), selectinload(Incident.notes)).order_by(Incident.timestamp.desc())
    if search:
        identifier = search.strip()
        if identifier.upper().startswith("SH-"):
            identifier = identifier[3:]
        pattern = f"%{identifier}%"
        statement = statement.where(
            (Incident.id.ilike(pattern)) | (func.substr(Incident.id, 1, 8).ilike(pattern)) |
            (Incident.employee_id.ilike(f"%{search.strip()}%")) | (Incident.employee_name.ilike(f"%{search.strip()}%"))
        )
    if risk_level:
        statement = statement.where(Incident.risk_level == risk_level.upper())
    if status:
        statement = statement.where(Incident.status == status.upper())
    return statement


@router.get("/incidents", dependencies=[Depends(require_permission("incident:read"))])
def incidents(
    search: str = Query(default="", max_length=160),
    risk_level: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    return {"items": [incident_dict(item) for item in db.scalars(_incident_query(search, risk_level, status))]}


@router.get("/incidents/{incident_id}", dependencies=[Depends(require_permission("incident:read"))])
def incident_detail(incident_id: str, db: Session = Depends(get_db)):
    item = db.scalar(select(Incident).options(selectinload(Incident.employee), selectinload(Incident.notes)).where(Incident.id == incident_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    result = incident_dict(item, include_notes=True)
    related = list(db.scalars(select(ActivityLog).where(ActivityLog.id.in_(result["activity_ids"])).order_by(ActivityLog.timestamp)))
    result["related_activities"] = [{
        "id": row.id, "employee_id": row.employee_id, "employee_name": row.employee_name,
        "department": row.department,
        "activity": row.activity, "file_name": row.file_name, "file_sensitivity": row.file_sensitivity,
        "timestamp": row.timestamp.isoformat() + "Z", "ip_address": row.ip_address, "status": row.status,
    } for row in related]
    return result


@router.patch("/incidents/{incident_id}/status", dependencies=[Depends(require_permission("incident:manage"))])
def update_status(incident_id: str, payload: StatusUpdate, db: Session = Depends(get_db)):
    item = db.scalar(select(Incident).options(selectinload(Incident.employee)).where(Incident.id == incident_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    previous = item.status
    if previous != payload.status:
        item.status = payload.status
        db.add(InvestigationNote(incident_id=item.id, note=f"Status changed from {previous} to {payload.status}.", note_type="STATUS"))
        db.commit()
    return incident_dict(item)


@router.post("/incidents/{incident_id}/notes", dependencies=[Depends(require_permission("incident:manage"))])
def add_note(incident_id: str, payload: NoteCreate, db: Session = Depends(get_db)):
    item = db.get(Incident, incident_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    note = InvestigationNote(incident_id=item.id, note=payload.note.strip(), note_type="NOTE")
    if not note.note:
        raise HTTPException(status_code=422, detail="A note cannot be empty.")
    db.add(note)
    db.commit()
    db.refresh(note)
    return {"id": note.id, "note": note.note, "note_type": note.note_type, "created_at": note.created_at.isoformat() + "Z"}


@router.get("/dashboard/stats", dependencies=[Depends(require_permission("dashboard:read"))])
def dashboard_stats(db: Session = Depends(get_db)):
    total_activities = db.scalar(select(func.count(ActivityLog.id))) or 0
    total_incidents = db.scalar(select(func.count(Incident.id))) or 0
    employee_count = db.scalar(select(func.count(func.distinct(Incident.employee_id)))) or 0
    risk_distribution = {risk: db.scalar(select(func.count(Incident.id)).where(Incident.risk_level == risk)) or 0 for risk in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    status_counts = {status: db.scalar(select(func.count(Incident.id)).where(Incident.status == status)) or 0 for status in ("OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE")}
    high_risk = risk_distribution["CRITICAL"] + risk_distribution["HIGH"]
    medium_risk = risk_distribution["MEDIUM"]
    daily = []
    today = datetime.utcnow().date()
    for days_ago in range(6, -1, -1):
        day = today - timedelta(days=days_ago)
        start = datetime.combine(day, datetime.min.time())
        end = start + timedelta(days=1)
        activities_count = db.scalar(select(func.count(ActivityLog.id)).where(ActivityLog.timestamp >= start, ActivityLog.timestamp < end)) or 0
        incidents_count = db.scalar(select(func.count(Incident.id)).where(Incident.timestamp >= start, Incident.timestamp < end)) or 0
        daily.append({"date": day.isoformat(), "label": day.strftime("%a"), "activities": activities_count, "incidents": incidents_count})
    recent = list(db.scalars(_incident_query("", None, None).limit(6)))
    return {
        "total_activities": total_activities,
        "total_incidents": total_incidents,
        "high_risk_incidents": high_risk,
        "medium_risk_incidents": medium_risk,
        "employees_flagged": employee_count,
        "risk_distribution": [{"risk_level": key, "count": value} for key, value in risk_distribution.items()],
        "status_distribution": [{"status": key, "count": value} for key, value in status_counts.items()],
        "activity_overview": daily,
        "recent_incidents": [incident_dict(item) for item in recent],
    }

