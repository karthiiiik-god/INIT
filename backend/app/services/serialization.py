import json


def incident_dict(incident, include_notes=False):
    item = {
        "id": incident.id,
        "employee_id": incident.employee_id,
        "employee_name": incident.employee_name,
        "department": incident.department,
        "activity_id": incident.activity_id,
        "activity": incident.activity,
        "file_name": incident.file_name,
        "timestamp": incident.timestamp.isoformat() + "Z",
        "ip_address": incident.ip_address,
        "risk_level": incident.risk_level,
        "reason": incident.reason,
        "evidence": json.loads(incident.evidence),
        "activity_ids": json.loads(incident.activity_ids),
        "detection_type": incident.detection_type,
        "status": incident.status,
        "created_at": incident.created_at.isoformat() + "Z",
    }
    if include_notes:
        item["notes"] = [
            {"id": note.id, "note": note.note, "note_type": note.note_type, "created_at": note.created_at.isoformat() + "Z"}
            for note in sorted(incident.notes, key=lambda n: n.created_at)
        ]
    return item

