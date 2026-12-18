from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ResourceClassification, TrustedDomain


def classify_resource(db: Session, resource_identifier: str) -> str:
    if not resource_identifier:
        return "UNKNOWN"
    row = db.get(ResourceClassification, resource_identifier)
    return row.classification if row and row.is_active else "UNKNOWN"


def classify_destination(db: Session, destination: str) -> str:
    value = destination.strip().casefold()
    if not value:
        return "UNKNOWN"
    if value in {"public", "anyone", "external", "public link", "anyone with the link"}:
        return "EXTERNAL"
    if value.startswith("\\\\") or value.startswith("file://"):
        return "INTERNAL"
    if "@" in value and not value.startswith("http"):
        domain = value.rsplit("@", 1)[-1].rstrip(".")
    else:
        parsed = urlparse(value if "://" in value else f"//{value}")
        domain = (parsed.hostname or "").casefold().rstrip(".")
    if not domain:
        return "UNKNOWN"
    trusted = {item.casefold().rstrip(".") for item in db.scalars(select(TrustedDomain.domain).where(TrustedDomain.is_active.is_(True)))}
    return "INTERNAL" if any(domain == item or domain.endswith(f".{item}") for item in trusted) else "EXTERNAL"
