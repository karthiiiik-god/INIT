from datetime import datetime
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EmailNoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class EmailStatusUpdate(BaseModel):
    status: str

    @field_validator("status")
    @classmethod
    def valid_status(cls, value: str) -> str:
        allowed = {"OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE"}
        normalized = value.strip().upper()
        if normalized not in allowed:
            raise ValueError("Status must be OPEN, UNDER INVESTIGATION, RESOLVED, or FALSE POSITIVE.")
        return normalized


class TrustedDomainCreate(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    label: str = Field(default="Trusted company domain", max_length=160)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        domain = value.strip().casefold().rstrip(".")
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Enter a valid domain name.") from exc
        if not re.fullmatch(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
            raise ValueError("Enter a hostname such as example.com, without an email address or URL.")
        return domain


class EmailNoteOut(BaseModel):
    id: int
    note: str
    note_type: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

