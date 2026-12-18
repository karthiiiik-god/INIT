from datetime import datetime, timezone
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


EVENT_TYPES = {
    "SESSION_LOGIN", "SESSION_LOGOUT", "SESSION_HEARTBEAT", "FILE_CREATE", "FILE_MODIFY", "FILE_DELETE",
    "FILE_ACCESS", "ACCESS_DENIED", "REMOVABLE_MEDIA", "PROCESS_START", "NETWORK_CONNECTION", "FILE_SHARE",
}
CLASSIFICATIONS = {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "HIGHLY_CONFIDENTIAL", "RESTRICTED"}


class EndpointEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=36, max_length=36)
    employee_id: str = Field(min_length=1, max_length=80)
    device_id: str = Field(min_length=1, max_length=36)
    session_id: str = Field(min_length=1, max_length=80)
    event_type: Literal[
        "SESSION_LOGIN", "SESSION_LOGOUT", "SESSION_HEARTBEAT", "FILE_CREATE", "FILE_MODIFY", "FILE_DELETE",
        "FILE_ACCESS", "ACCESS_DENIED", "REMOVABLE_MEDIA", "PROCESS_START", "NETWORK_CONNECTION", "FILE_SHARE",
    ]
    resource_identifier: str = Field(default="", max_length=512)
    action: str = Field(min_length=1, max_length=100)
    event_timestamp: datetime
    source: Literal[
        "SIMULATED_UI", "AGENT_SESSION", "READ_DIRECTORY_CHANGES",
        "WINDOWS_SECURITY_EVENT_LOG", "PSUTIL_PROCESS", "PSUTIL_REMOVABLE_MEDIA", "PSUTIL_NETWORK",
    ]
    result: Literal["SUCCESS", "DENIED", "FAILURE", "CONNECTED", "DISCONNECTED", "UNKNOWN"] = "SUCCESS"
    sharing_destination: str = Field(default="", max_length=512)
    permission_status: Literal["UNKNOWN", "ALLOWED", "DENIED", "REQUIRES_APPROVAL"] = "UNKNOWN"
    metadata: dict[str, str | int | bool] = Field(default_factory=dict)

    @field_validator("event_id")
    @classmethod
    def normalize_event_uuid(cls, value: str) -> str:
        return str(uuid.UUID(value))

    @field_validator("employee_id", "device_id", "session_id", "action", "resource_identifier", "sharing_destination")
    @classmethod
    def trim_text(cls, value: str) -> str:
        value = value.strip()
        if "\x00" in value:
            raise ValueError("NUL characters are not allowed.")
        return value

    @field_validator("event_timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    @field_validator("metadata")
    @classmethod
    def safe_metadata(cls, value: dict) -> dict:
        allowed = {"process_name", "access_mask", "volume_label", "collector_version", "windows_event_id", "remote_ip", "remote_port", "protocol"}
        if len(value) > 10 or set(value) - allowed:
            raise ValueError("Metadata contains unsupported fields.")
        for item in value.values():
            if isinstance(item, str) and (len(item) > 240 or "\x00" in item):
                raise ValueError("Metadata values must be short text.")
        return value

    @model_validator(mode="after")
    def require_sharing_details(self):
        if self.event_type == "FILE_SHARE" and not self.sharing_destination:
            raise ValueError("A simulated share event needs a destination.")
        if self.event_type == "FILE_SHARE" and not self.resource_identifier:
            raise ValueError("A file sharing event needs a resource identifier.")
        if self.event_type != "FILE_SHARE" and (self.sharing_destination or self.permission_status != "UNKNOWN"):
            raise ValueError("Sharing details are only valid for FILE_SHARE events.")
        if self.source != "SIMULATED_UI":
            expected_source = {
                "SESSION_LOGIN": "AGENT_SESSION", "SESSION_LOGOUT": "AGENT_SESSION", "SESSION_HEARTBEAT": "AGENT_SESSION",
                "FILE_CREATE": "READ_DIRECTORY_CHANGES", "FILE_MODIFY": "READ_DIRECTORY_CHANGES",
                "FILE_DELETE": "READ_DIRECTORY_CHANGES", "FILE_ACCESS": "WINDOWS_SECURITY_EVENT_LOG",
                "ACCESS_DENIED": "WINDOWS_SECURITY_EVENT_LOG", "REMOVABLE_MEDIA": "PSUTIL_REMOVABLE_MEDIA",
                "PROCESS_START": "PSUTIL_PROCESS", "NETWORK_CONNECTION": "PSUTIL_NETWORK",
            }.get(self.event_type)
            if expected_source != self.source:
                raise ValueError("Event source does not match the event type.")
        return self


class EndpointEventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EndpointEventInput] = Field(min_length=1, max_length=200)


class ManagedDeviceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    employee_id: str = Field(min_length=1, max_length=80)
    device_name: str = Field(min_length=1, max_length=160)
    platform: Literal["WINDOWS"] = "WINDOWS"
    source_mode: Literal["SIMULATED", "WINDOWS_AGENT"] = "SIMULATED"

    @field_validator("employee_id", "device_name")
    @classmethod
    def strip(cls, value: str) -> str:
        return value.strip()


class DeviceDecision(BaseModel):
    reason: str = Field(default="", max_length=500)

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        return value.strip()


class ResourceClassificationUpsert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resource_identifier: str = Field(min_length=1, max_length=512)
    classification: Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "HIGHLY_CONFIDENTIAL", "RESTRICTED"]
    allowed_departments: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("resource_identifier")
    @classmethod
    def strip_resource(cls, value: str) -> str:
        normalized = value.strip()
        if "\x00" in normalized:
            raise ValueError("NUL characters are not allowed.")
        return normalized

    @field_validator("allowed_departments")
    @classmethod
    def normalize_departments(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values if value and value.strip()]
        if any(len(value) > 120 for value in cleaned):
            raise ValueError("Department names must be 120 characters or fewer.")
        return list(dict.fromkeys(cleaned))


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE"]


class AlertNoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(min_length=1, max_length=4000)

    @field_validator("note")
    @classmethod
    def trim_note(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("A note cannot be empty.")
        return value
