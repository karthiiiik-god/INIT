import base64
import csv
import hashlib
import io
import json
import os
import re
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.detection.email_engine import analyze_email
from app.models import EmailAnalysis, EmailIndicator, EmailInvestigation, EmailInvestigationNote, EmailRecord, TrustedDomain
from app.schemas.email import EmailNoteCreate, EmailStatusUpdate, TrustedDomainCreate
from app.services.email_parser import dedupe_hash, parse_csv_record, parse_message_bytes, safe_filename
from app.security.authorization import require_permission

router = APIRouter(prefix="/api")
MAX_EMAIL_FILE_BYTES = 10 * 1024 * 1024
MAX_EMAIL_BATCH_BYTES = 40 * 1024 * 1024
CSV_REQUIRED = {"subject", "body"}
CSV_ALIASES = {
    "subject": {"subject"},
    "body": {"body", "email_body", "message"},
}
EMAIL_STATUSES = ("OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE")


def seed_trusted_domains(db: Session) -> None:
    configured = [item.strip().casefold().rstrip(".") for item in os.getenv("SHIELD_TRUSTED_DOMAINS", "").split(",") if item.strip()]
    if not list(db.scalars(select(TrustedDomain.id).limit(1))):
        if configured:
            domains = [(domain, "Configured company domain", False) for domain in configured]
        else:
            domains = [("shield.example", "Synthetic sample company domain", True)]
        for domain, label, is_demo in domains:
            db.add(TrustedDomain(domain=domain, label=label, is_demo=is_demo, is_active=True))
        db.commit()
    elif configured:
        rows = list(db.scalars(select(TrustedDomain)))
        existing = {item.domain: item for item in rows}
        for item in rows:
            if item.is_demo and item.domain not in configured:
                item.is_active = False
        for domain in configured:
            item = existing.get(domain)
            if item is None:
                db.add(TrustedDomain(domain=domain, label="Configured company domain", is_demo=False, is_active=True))
            else:
                item.is_demo = False
                item.is_active = True
                if item.label == "Synthetic sample company domain":
                    item.label = "Configured company domain"
        db.commit()


def _trusted_domains(db: Session) -> list[str]:
    return list(db.scalars(select(TrustedDomain.domain).where(TrustedDomain.is_active.is_(True))))


def _auth_status(data: dict) -> dict:
    auth = data.get("authentication") or {}
    return {name: auth.get(name, "NOT PROVIDED") for name in ("spf", "dkim", "dmarc")}


def _analysis_data(email: EmailRecord, db: Session) -> dict:
    return analyze_email({
        "sender_name": email.sender_name,
        "sender_email": email.sender_email,
        "recipient_email": email.recipient_email,
        "subject": email.subject,
        "body": email.body,
        "reply_to": email.reply_to,
        "cc": email.cc,
        "urls": json.loads(email.urls_json),
        "links": json.loads(email.links_json),
        "attachments": json.loads(email.attachments_json),
        "authentication": json.loads(email.authentication_json),
    }, _trusted_domains(db))


def _email_dict(email: EmailRecord, include_detail: bool = False) -> dict:
    analysis = email.analysis
    investigation = email.investigation
    item = {
        "id": email.id,
        "email_id": email.id,
        "investigation_id": investigation.id if investigation else None,
        "source_filename": email.source_filename,
        "source_format": email.source_format,
        "uploaded_at": email.uploaded_at.isoformat() + "Z",
        "sender_name": email.sender_name,
        "sender_email": email.sender_email,
        "sender_domain": email.sender_email.rsplit("@", 1)[-1].casefold() if "@" in email.sender_email else "",
        "recipient_email": email.recipient_email,
        "subject": email.subject,
        "email_timestamp": email.email_timestamp.isoformat() + "Z" if email.email_timestamp else None,
        "reply_to": email.reply_to,
        "cc": email.cc,
        "risk_score": analysis.risk_score if analysis else 0,
        "severity": analysis.severity if analysis else "LOW",
        "threat_classification": analysis.threat_classification if analysis else "Not analyzed",
        "is_suspicious": analysis.is_suspicious if analysis else False,
        "is_phishing": analysis.is_phishing if analysis else False,
        "is_impersonation": analysis.is_impersonation if analysis else False,
        "status": investigation.status if investigation else "OPEN",
    }
    if include_detail:
        item.update({
            "body": email.body,
            "headers": json.loads(email.headers_json),
            "urls": json.loads(email.urls_json),
            "links": json.loads(email.links_json),
            "attachments": json.loads(email.attachments_json),
            "authentication": json.loads(email.authentication_json),
            "indicators": [{
                "code": indicator.code,
                "title": indicator.title,
                "points": indicator.points,
                "explanation": indicator.explanation,
                "evidence": indicator.evidence,
            } for indicator in sorted(email.indicators, key=lambda row: row.id)],
            "original_text": email.original_text,
            "source_record": json.loads(email.source_record_json),
            "notes": [{
                "id": note.id,
                "note": note.note,
                "note_type": note.note_type,
                "created_at": note.created_at.isoformat() + "Z",
            } for note in sorted(investigation.notes, key=lambda row: row.created_at)] if investigation else [],
        })
    return item


def _validated_email(data: dict, row_label: str) -> list[str]:
    issues = []
    if not data.get("subject", "").strip() and not data.get("body", "").strip():
        issues.append(f"{row_label}: email has no subject or body")
    if len(data.get("sender_email", "")) > 320:
        issues.append(f"{row_label}: sender address is too long")
    if len(data.get("body", "")) > 10 * 1024 * 1024:
        issues.append(f"{row_label}: extracted message body exceeds 10 MB")
    return issues


def _store_email(db: Session, data: dict, digest: str) -> bool:
    if db.scalar(select(EmailRecord.id).where(EmailRecord.dedupe_hash == digest)) is not None:
        return False
    email = EmailRecord(
        id=str(uuid.uuid4()),
        dedupe_hash=digest,
        source_filename=safe_filename(data["source_filename"]),
        source_format=data["source_format"],
        sender_name=(data.get("sender_name") or "")[:300],
        sender_email=(data.get("sender_email") or "")[:320],
        recipient_email=(data.get("recipient_email") or "")[:1000],
        subject=(data.get("subject") or "")[:1000],
        body=data.get("body") or "",
        email_timestamp=data.get("email_timestamp"),
        reply_to=(data.get("reply_to") or "")[:1000],
        cc=(data.get("cc") or "")[:1000],
        headers_json=json.dumps(data.get("headers") or {}, ensure_ascii=False),
        urls_json=json.dumps(data.get("urls") or [], ensure_ascii=False),
        links_json=json.dumps(data.get("links") or [], ensure_ascii=False),
        attachments_json=json.dumps(data.get("attachments") or [], ensure_ascii=False),
        authentication_json=json.dumps(data.get("authentication") or {}, ensure_ascii=False),
        original_evidence_b64=data["original_evidence_b64"],
        original_text=data.get("original_text") or "",
        source_record_json=json.dumps(data.get("source_record") or {}, ensure_ascii=False),
    )
    db.add(email)
    db.flush()
    result = _analysis_data(email, db)
    email.analysis = EmailAnalysis(
        email_id=email.id,
        risk_score=result["risk_score"],
        severity=result["severity"],
        threat_classification=result["threat_classification"],
        is_suspicious=result["is_suspicious"],
        is_phishing=result["is_phishing"],
        is_impersonation=result["is_impersonation"],
    )
    email.indicators = [EmailIndicator(
        email_id=email.id,
        code=indicator["code"],
        title=indicator["title"],
        points=indicator["points"],
        explanation=indicator["explanation"],
        evidence=indicator["evidence"],
    ) for indicator in result["indicators"]]
    email.investigation = EmailInvestigation(id=str(uuid.uuid4()), email_id=email.id, status="OPEN")
    db.flush()
    return True


def _email_query(
    db: Session,
    search: str = "",
    severity: str | None = None,
    threat_type: str | None = None,
    status: str | None = None,
    suspicious_only: bool = False,
    impersonation_only: bool = False,
    phishing_only: bool = False,
):
    statement = select(EmailRecord).join(EmailRecord.analysis).join(EmailRecord.investigation).options(
        selectinload(EmailRecord.analysis), selectinload(EmailRecord.investigation),
    ).order_by(EmailRecord.uploaded_at.desc())
    if search:
        pattern = f"%{search.strip()}%"
        statement = statement.where(
            EmailRecord.sender_email.ilike(pattern) | EmailRecord.sender_name.ilike(pattern) |
            EmailRecord.recipient_email.ilike(pattern) | EmailRecord.subject.ilike(pattern) | EmailRecord.id.ilike(pattern)
        )
    if severity:
        statement = statement.where(EmailAnalysis.severity == severity.upper())
    if threat_type:
        statement = statement.where(EmailAnalysis.threat_classification == threat_type)
    if status:
        statement = statement.where(EmailInvestigation.status == status.upper())
    if suspicious_only:
        statement = statement.where(EmailAnalysis.is_suspicious.is_(True))
    if impersonation_only:
        statement = statement.where(EmailAnalysis.is_impersonation.is_(True))
    if phishing_only:
        statement = statement.where(EmailAnalysis.is_phishing.is_(True))
    return statement


@router.post("/emails/upload", dependencies=[Depends(require_permission("email:upload"))])
async def upload_emails(files: list[UploadFile] = File(...), db: Session = Depends(get_db)):
    if not files:
        raise HTTPException(status_code=400, detail="Choose at least one .eml, .txt, or .csv file.")
    aggregate_size = 0
    processed_ids = []
    summary = {
        "files_received": len(files), "emails_processed": 0, "suspicious_emails": 0,
        "impersonation_attempts": 0, "critical_alerts": 0, "duplicates_skipped": 0,
        "invalid_records": [], "invalid_files": [],
    }
    for upload in files:
        filename = safe_filename(Path((upload.filename or "").replace("\\", "/")).name)
        extension = Path(filename).suffix.casefold()
        if extension not in {".eml", ".txt", ".csv"}:
            summary["invalid_files"].append({"filename": filename, "error": "Only .eml, .txt, and .csv files are accepted."})
            continue
        raw = await upload.read(MAX_EMAIL_FILE_BYTES + 1)
        aggregate_size += len(raw)
        if len(raw) > MAX_EMAIL_FILE_BYTES:
            summary["invalid_files"].append({"filename": filename, "error": "File exceeds the 10 MB limit."})
            continue
        if aggregate_size > MAX_EMAIL_BATCH_BYTES:
            raise HTTPException(status_code=413, detail="The complete upload batch must be 40 MB or smaller.")
        if not raw:
            summary["invalid_files"].append({"filename": filename, "error": "File is empty."})
            continue
        if extension == ".csv":
            try:
                frame = pd.read_csv(io.BytesIO(raw), dtype=str, keep_default_na=False)
            except Exception:
                summary["invalid_files"].append({"filename": filename, "error": "CSV could not be parsed."})
                continue
            frame.columns = [str(column).strip().casefold() for column in frame.columns]
            if not CSV_REQUIRED.issubset(set(frame.columns)):
                missing = sorted(CSV_REQUIRED - set(frame.columns))
                summary["invalid_files"].append({"filename": filename, "error": f"CSV is missing required columns: {', '.join(missing)}."})
                continue
            for index, row in frame.iterrows():
                source = {str(key): str(value) for key, value in row.items()}
                data = parse_csv_record(source, filename)
                issues = _validated_email(data, f"Row {int(index) + 2}")
                if issues:
                    summary["invalid_records"].append({"filename": filename, "row": int(index) + 2, "issues": issues})
                    continue
                digest_bytes = json.dumps(source, sort_keys=True, ensure_ascii=False).encode("utf-8")
                if _store_email(db, data, dedupe_hash(digest_bytes)):
                    summary["emails_processed"] += 1
                    processed_ids.append(db.scalar(select(EmailRecord.id).where(EmailRecord.dedupe_hash == dedupe_hash(digest_bytes))))
                else:
                    summary["duplicates_skipped"] += 1
        else:
            try:
                data = parse_message_bytes(raw, filename, extension[1:])
                issues = _validated_email(data, filename)
                if issues:
                    summary["invalid_files"].append({"filename": filename, "error": "; ".join(issues)})
                    continue
                if _store_email(db, data, dedupe_hash(raw)):
                    summary["emails_processed"] += 1
                    processed_ids.append(db.scalar(select(EmailRecord.id).where(EmailRecord.dedupe_hash == dedupe_hash(raw))))
                else:
                    summary["duplicates_skipped"] += 1
            except Exception:
                summary["invalid_files"].append({"filename": filename, "error": "Email message could not be parsed safely."})
    db.flush()
    db.commit()
    records = list(db.scalars(select(EmailRecord).join(EmailRecord.analysis).where(EmailRecord.id.in_(processed_ids)))) if processed_ids else []
    for record in records:
        if record.analysis.is_suspicious:
            summary["suspicious_emails"] += 1
        if record.analysis.is_impersonation:
            summary["impersonation_attempts"] += 1
        if record.analysis.severity == "CRITICAL":
            summary["critical_alerts"] += 1
    summary["summary"] = (
        f"{summary['emails_processed']} emails analyzed; {summary['suspicious_emails']} potential threats, "
        f"{summary['impersonation_attempts']} suspected impersonation attempts, and {summary['critical_alerts']} critical alerts."
    )
    return summary


@router.get("/emails", dependencies=[Depends(require_permission("email:read"))])
def list_emails(
    search: str = Query(default="", max_length=240),
    severity: str | None = Query(default=None),
    threat_type: str | None = Query(default=None),
    status: str | None = Query(default=None),
    suspicious_only: bool = Query(default=False),
    impersonation_only: bool = Query(default=False),
    phishing_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    statement = _email_query(db, search, severity, threat_type, status, suspicious_only, impersonation_only, phishing_only)
    count_statement = select(func.count(EmailRecord.id)).join(EmailRecord.analysis).join(EmailRecord.investigation)
    filtered = statement.whereclause
    if filtered is not None:
        count_statement = count_statement.where(filtered)
    items = list(db.scalars(statement.offset(offset).limit(limit)))
    return {"items": [_email_dict(item) for item in items], "total": db.scalar(count_statement) or 0, "limit": limit, "offset": offset}


@router.get("/emails/sample-dataset")
def sample_email_dataset():
    from app.services.sample_emails import sample_email_rows
    frame = pd.DataFrame(sample_email_rows())
    content = frame.to_csv(index=False).encode("utf-8")
    return Response(content, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="shield_sample_emails.csv"'})


@router.get("/emails/{email_id}", dependencies=[Depends(require_permission("email:read"))])
def email_detail(email_id: str, db: Session = Depends(get_db)):
    item = db.scalar(select(EmailRecord).options(
        selectinload(EmailRecord.analysis), selectinload(EmailRecord.indicators),
        selectinload(EmailRecord.investigation).selectinload(EmailInvestigation.notes),
    ).where(EmailRecord.id == email_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Email evidence not found.")
    return _email_dict(item, include_detail=True)


@router.get("/emails/{email_id}/analysis", dependencies=[Depends(require_permission("email:read"))])
def email_analysis(email_id: str, db: Session = Depends(get_db)):
    item = db.scalar(select(EmailRecord).options(selectinload(EmailRecord.analysis), selectinload(EmailRecord.indicators)).where(EmailRecord.id == email_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Email evidence not found.")
    return {
        "email_id": item.id,
        "risk_score": item.analysis.risk_score,
        "severity": item.analysis.severity,
        "threat_classification": item.analysis.threat_classification,
        "indicators": _email_dict(item, include_detail=True)["indicators"],
    }


@router.post("/emails/{email_id}/analyze", dependencies=[Depends(require_permission("email:manage"))])
def reanalyze_email(email_id: str, db: Session = Depends(get_db)):
    item = db.scalar(select(EmailRecord).options(selectinload(EmailRecord.analysis), selectinload(EmailRecord.indicators)).where(EmailRecord.id == email_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Email evidence not found.")
    db.query(EmailIndicator).filter(EmailIndicator.email_id == item.id).delete(synchronize_session=False)
    result = _analysis_data(item, db)
    item.analysis.risk_score = result["risk_score"]
    item.analysis.severity = result["severity"]
    item.analysis.threat_classification = result["threat_classification"]
    item.analysis.is_suspicious = result["is_suspicious"]
    item.analysis.is_phishing = result["is_phishing"]
    item.analysis.is_impersonation = result["is_impersonation"]
    item.analysis.analyzed_at = datetime.utcnow()
    for indicator in result["indicators"]:
        db.add(EmailIndicator(email_id=item.id, code=indicator["code"], title=indicator["title"], points=indicator["points"], explanation=indicator["explanation"], evidence=indicator["evidence"]))
    db.commit()
    return {"email_id": item.id, "risk_score": result["risk_score"], "severity": result["severity"], "threat_classification": result["threat_classification"], "indicators": result["indicators"]}


@router.get("/emails/{email_id}/evidence", dependencies=[Depends(require_permission("email:read"))])
def download_email_evidence(email_id: str, db: Session = Depends(get_db)):
    item = db.get(EmailRecord, email_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Email evidence not found.")
    try:
        content = base64.b64decode(item.original_evidence_b64, validate=True)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Stored evidence failed its integrity check.") from exc
    extension = "eml" if item.source_format == "eml" else "txt" if item.source_format == "txt" else "json"
    media_type = "message/rfc822" if extension == "eml" else "text/plain; charset=utf-8" if extension == "txt" else "application/json"
    filename = f"{item.id}.{extension}"
    return Response(content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/email-investigations", dependencies=[Depends(require_permission("email:read"))])
def list_email_investigations(
    search: str = Query(default="", max_length=240),
    severity: str | None = Query(default=None),
    threat_type: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    items = list_emails(search=search, severity=severity, threat_type=threat_type, status=status, suspicious_only=True, impersonation_only=False, limit=500, offset=0, db=db)
    return {"items": items["items"], "total": items["total"]}


@router.get("/email-investigations/{investigation_id}", dependencies=[Depends(require_permission("email:read"))])
def email_investigation_detail(investigation_id: str, db: Session = Depends(get_db)):
    investigation = db.scalar(select(EmailInvestigation).options(
        selectinload(EmailInvestigation.email).selectinload(EmailRecord.analysis),
        selectinload(EmailInvestigation.email).selectinload(EmailRecord.indicators),
        selectinload(EmailInvestigation.notes),
    ).where(EmailInvestigation.id == investigation_id))
    if investigation is None:
        raise HTTPException(status_code=404, detail="Email investigation not found.")
    result = _email_dict(investigation.email, include_detail=True)
    result["investigation_id"] = investigation.id
    result["status"] = investigation.status
    result["notes"] = [{"id": note.id, "note": note.note, "note_type": note.note_type, "created_at": note.created_at.isoformat() + "Z"} for note in sorted(investigation.notes, key=lambda row: row.created_at)]
    return result


@router.patch("/email-investigations/{investigation_id}/status", dependencies=[Depends(require_permission("email:investigate"))])
def update_email_status(investigation_id: str, payload: EmailStatusUpdate, db: Session = Depends(get_db)):
    item = db.scalar(select(EmailInvestigation).options(selectinload(EmailInvestigation.email).selectinload(EmailRecord.analysis)).where(EmailInvestigation.id == investigation_id))
    if item is None:
        raise HTTPException(status_code=404, detail="Email investigation not found.")
    old = item.status
    if old != payload.status:
        item.status = payload.status
        item.updated_at = datetime.utcnow()
        db.add(EmailInvestigationNote(investigation_id=item.id, note=f"Status changed from {old} to {payload.status}.", note_type="STATUS"))
        db.commit()
    return {"investigation_id": item.id, "email_id": item.email_id, "status": item.status}


@router.post("/email-investigations/{investigation_id}/notes", dependencies=[Depends(require_permission("email:investigate"))])
def add_email_note(investigation_id: str, payload: EmailNoteCreate, db: Session = Depends(get_db)):
    item = db.get(EmailInvestigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Email investigation not found.")
    text = payload.note.strip()
    if not text:
        raise HTTPException(status_code=422, detail="A note cannot be empty.")
    note = EmailInvestigationNote(investigation_id=item.id, note=text, note_type="NOTE")
    db.add(note)
    db.commit()
    db.refresh(note)
    return {"id": note.id, "note": note.note, "note_type": note.note_type, "created_at": note.created_at.isoformat() + "Z"}


@router.get("/trusted-domains", dependencies=[Depends(require_permission("email:manage"))])
def list_trusted_domains(db: Session = Depends(get_db)):
    rows = db.scalars(select(TrustedDomain).where(TrustedDomain.is_active.is_(True)).order_by(TrustedDomain.domain))
    return {"items": [{"id": row.id, "domain": row.domain, "label": row.label, "is_demo": row.is_demo} for row in rows]}


@router.post("/trusted-domains", dependencies=[Depends(require_permission("email:manage"))])
def add_trusted_domain(payload: TrustedDomainCreate, db: Session = Depends(get_db)):
    item = db.scalar(select(TrustedDomain).where(TrustedDomain.domain == payload.domain))
    if item:
        item.is_active = True
        item.label = payload.label.strip() or "Trusted company domain"
    else:
        item = TrustedDomain(domain=payload.domain, label=payload.label.strip() or "Trusted company domain", is_demo=False, is_active=True)
        db.add(item)
    db.commit()
    db.refresh(item)
    return {"id": item.id, "domain": item.domain, "label": item.label, "is_demo": item.is_demo}


@router.delete("/trusted-domains/{domain_id}", dependencies=[Depends(require_permission("email:manage"))])
def remove_trusted_domain(domain_id: int, db: Session = Depends(get_db)):
    item = db.get(TrustedDomain, domain_id)
    if item is None or not item.is_active:
        raise HTTPException(status_code=404, detail="Trusted domain not found.")
    item.is_active = False
    db.commit()
    return {"removed": item.domain}


def email_dashboard_data(db: Session) -> dict:
    emails_total = db.scalar(select(func.count(EmailRecord.id))) or 0
    phishing = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.is_phishing.is_(True))) or 0
    impersonation = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.is_impersonation.is_(True))) or 0
    critical = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.severity == "CRITICAL")) or 0
    suspicious = db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.is_suspicious.is_(True))) or 0
    risk_distribution = [{"severity": level, "count": db.scalar(select(func.count(EmailAnalysis.email_id)).where(EmailAnalysis.severity == level)) or 0} for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
    return {
        "total_emails_analyzed": emails_total,
        "phishing_attempts_detected": phishing,
        "impersonation_attempts": impersonation,
        "critical_email_threats": critical,
        "suspicious_emails": suspicious,
        "risk_distribution": risk_distribution,
        "recent_email_alerts": [_email_dict(item) for item in db.scalars(_email_query(db, suspicious_only=True).limit(8))],
        "email_trends": email_dashboard_trends(db)["items"],
        "top_suspicious_senders": email_top_senders(db)["items"],
    }


def email_dashboard_trends(db: Session) -> dict:
    today = datetime.utcnow().date()
    rows = []
    for days_ago in range(6, -1, -1):
        day = today - timedelta(days=days_ago)
        start = datetime.combine(day, datetime.min.time())
        end = start + timedelta(days=1)
        emails = db.scalar(select(func.count(EmailRecord.id)).where(EmailRecord.uploaded_at >= start, EmailRecord.uploaded_at < end)) or 0
        suspicious = db.scalar(select(func.count(EmailRecord.id)).join(EmailRecord.analysis).where(
            EmailRecord.uploaded_at >= start, EmailRecord.uploaded_at < end, EmailAnalysis.is_suspicious.is_(True)
        )) or 0
        impersonations = db.scalar(select(func.count(EmailRecord.id)).join(EmailRecord.analysis).where(
            EmailRecord.uploaded_at >= start, EmailRecord.uploaded_at < end, EmailAnalysis.is_impersonation.is_(True)
        )) or 0
        rows.append({"date": day.isoformat(), "label": day.strftime("%a"), "emails": emails, "suspicious": suspicious, "impersonations": impersonations})
    return {"items": rows}


def email_top_senders(db: Session) -> dict:
    suspicious_count = func.sum(case((EmailAnalysis.is_suspicious.is_(True), 1), else_=0))
    rows = db.execute(select(
        EmailRecord.sender_email,
        func.count(EmailRecord.id).label("total"),
        suspicious_count.label("suspicious"),
    ).join(EmailRecord.analysis).group_by(EmailRecord.sender_email).having(suspicious_count > 0).order_by(suspicious_count.desc(), func.count(EmailRecord.id).desc()).limit(8)).all()
    return {"items": [{"sender_email": row.sender_email or "(missing sender)", "total_emails": row.total, "suspicious_count": row.suspicious or 0} for row in rows]}


@router.get("/email-dashboard/stats", dependencies=[Depends(require_permission("dashboard:read"))])
def email_dashboard_stats(db: Session = Depends(get_db)):
    return email_dashboard_data(db)


@router.get("/email-dashboard/trends", dependencies=[Depends(require_permission("dashboard:read"))])
def email_dashboard_trends_route(db: Session = Depends(get_db)):
    return email_dashboard_trends(db)


@router.get("/email-dashboard/top-senders", dependencies=[Depends(require_permission("dashboard:read"))])
def email_top_senders_route(db: Session = Depends(get_db)):
    return email_top_senders(db)



