"""Explainable, configurable rules for potential data-loss incidents."""
import hashlib
import json
import os
import uuid
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ActivityLog, Incident


def threshold(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, default)))
    except ValueError:
        return default


BULK_DOWNLOAD_COUNT = threshold("SHIELD_BULK_DOWNLOAD_COUNT", 5)
RESTRICTED_ACCESS_COUNT = threshold("SHIELD_RESTRICTED_ACCESS_COUNT", 3)
FAILED_LOGIN_COUNT = threshold("SHIELD_FAILED_LOGIN_COUNT", 5)
FILE_DELETION_COUNT = threshold("SHIELD_FILE_DELETION_COUNT", 3)


def _sensitive(row: ActivityLog) -> bool:
    value = row.file_sensitivity.casefold()
    return any(term in value for term in ("confidential", "restricted", "secret", "high"))


def _failed(row: ActivityLog) -> bool:
    value = row.status.casefold().replace("_", " ").replace("-", " ")
    return any(term in value for term in ("fail", "denied", "unauthorized", "blocked", "error"))


def _window_groups(rows: list[ActivityLog], span: timedelta) -> list[list[ActivityLog]]:
    groups = []
    left = 0
    for right, row in enumerate(rows):
        while left <= right and row.timestamp - rows[left].timestamp > span:
            left += 1
        groups.append(rows[left : right + 1])
    return groups


def _rule_candidate(rule: str, rows: list[ActivityLog], risk: str, reason: str, evidence: str):
    rows = sorted({row.id: row for row in rows}.values(), key=lambda item: (item.timestamp, item.id))
    ids = [row.id for row in rows]
    payload = {"rule": rule, "activity_ids": ids}
    signature = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    anchor = rows[-1]
    evidence_rows = [
        {
            "activity_id": row.id,
            "timestamp": row.timestamp.isoformat() + "Z",
            "activity": row.activity,
            "file_name": row.file_name,
            "file_sensitivity": row.file_sensitivity,
            "ip_address": row.ip_address,
            "status": row.status,
        }
        for row in rows
    ]
    return Incident(
        id=uuid.uuid4().hex,
        signature=signature,
        employee_id=anchor.employee_id,
        employee_name=anchor.employee_name,
        department=anchor.department,
        activity_id=anchor.id,
        activity=anchor.activity,
        file_name=anchor.file_name,
        timestamp=anchor.timestamp,
        ip_address=anchor.ip_address,
        risk_level=risk,
        reason=reason,
        evidence=json.dumps({"summary": evidence, "records": evidence_rows}),
        activity_ids=json.dumps(ids),
        detection_type=rule,
    )


def run_detection(db: Session) -> int:
    rows = list(db.scalars(select(ActivityLog).order_by(ActivityLog.employee_id, ActivityLog.timestamp, ActivityLog.id)))
    by_employee: dict[str, list[ActivityLog]] = defaultdict(list)
    for row in rows:
        by_employee[row.employee_id].append(row)

    candidates: list[Incident] = []
    for employee_rows in by_employee.values():
        # Confidential bulk downloads in a rolling hour.
        downloads = [row for row in employee_rows if _sensitive(row) and any(term in row.activity.casefold() for term in ("download", "export"))]
        for group in _window_groups(downloads, timedelta(hours=1)):
            if len(group) >= BULK_DOWNLOAD_COUNT:
                candidates.append(_rule_candidate(
                    "BULK_CONFIDENTIAL_DOWNLOAD", group, "HIGH",
                    f"{len(group)} sensitive file downloads occurred within one hour (threshold: {BULK_DOWNLOAD_COUNT}).",
                    "A burst of confidential or restricted file downloads can indicate collection before data removal.",
                ))
                break

        # Sensitive access outside standard hours (22:00–06:00, UTC as recorded).
        for row in employee_rows:
            if _sensitive(row) and (row.timestamp.hour >= 22 or row.timestamp.hour < 6):
                candidates.append(_rule_candidate(
                    "SENSITIVE_OFF_HOURS_ACCESS", [row], "MEDIUM",
                    f"Sensitive file access at {row.timestamp:%H:%M} UTC falls in the configured unusual-hours window (22:00–06:00).",
                    "The accessed file is classified as sensitive and the recorded time is outside normal working hours.",
                ))

        # Repeated restricted access attempts, including denied attempts.
        restricted = [row for row in employee_rows if "restricted" in row.file_sensitivity.casefold()]
        for group in _window_groups(restricted, timedelta(minutes=60)):
            if len(group) >= RESTRICTED_ACCESS_COUNT:
                candidates.append(_rule_candidate(
                    "REPEATED_RESTRICTED_ACCESS", group, "HIGH",
                    f"{len(group)} restricted-file accesses occurred within 60 minutes (threshold: {RESTRICTED_ACCESS_COUNT}).",
                    "Repeated access to restricted files warrants review of the employee's need and authorization.",
                ))
                break

        for row in employee_rows:
            haystack = f"{row.activity} {row.status}".casefold()
            if any(term in haystack for term in ("unauthorized", "access denied", "permission denied")) or (
                "access" in row.activity.casefold() and row.status.casefold() in {"denied", "unauthorized", "blocked"}
            ):
                candidates.append(_rule_candidate(
                    "UNAUTHORIZED_ACCESS_ATTEMPT", [row], "HIGH",
                    "The activity or result explicitly records an unauthorized or denied access attempt.",
                    "A denied access event is recorded in the original activity log.",
                ))

        failed_logins = [
            row for row in employee_rows
            if any(term in row.activity.casefold() for term in ("login", "log in", "sign in")) and _failed(row)
        ]
        for group in _window_groups(failed_logins, timedelta(minutes=15)):
            if len(group) >= FAILED_LOGIN_COUNT:
                candidates.append(_rule_candidate(
                    "REPEATED_FAILED_LOGINS", group, "HIGH",
                    f"{len(group)} failed login attempts occurred within 15 minutes (threshold: {FAILED_LOGIN_COUNT}).",
                    "A concentrated sequence of failed sign-in events may indicate credential guessing or account misuse.",
                ))
                break

        for row in employee_rows:
            activity = row.activity.casefold()
            if _sensitive(row) and any(term in activity for term in ("external transfer", "transfer external", "external upload", "send externally")):
                candidates.append(_rule_candidate(
                    "EXTERNAL_CONFIDENTIAL_TRANSFER", [row], "CRITICAL",
                    "A sensitive file activity explicitly records a transfer or upload to an external destination.",
                    "The source log labels the activity as an external transfer and the file as sensitive.",
                ))

        deletions = [row for row in employee_rows if any(term in row.activity.casefold() for term in ("delete file", "file deletion", "delete document"))]
        for group in _window_groups(deletions, timedelta(hours=1)):
            if len(group) >= FILE_DELETION_COUNT:
                candidates.append(_rule_candidate(
                    "UNUSUAL_FILE_DELETION", group, "MEDIUM",
                    f"{len(group)} file deletion events occurred within one hour (threshold: {FILE_DELETION_COUNT}).",
                    "A burst of file deletions may remove records or disrupt recovery and should be checked against approved work.",
                ))
                break

    added = 0
    for incident in candidates:
        if db.scalar(select(Incident.id).where(Incident.signature == incident.signature)) is None:
            db.add(incident)
            added += 1
    db.flush()
    return added

