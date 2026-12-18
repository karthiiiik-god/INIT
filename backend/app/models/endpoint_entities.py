from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class ForensicSession(Base):
    __tablename__ = "forensic_sessions"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("identity_employees.employee_id"), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("managed_devices.id"), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE", index=True)
    source_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="SIMULATED")
    provenance: Mapped[str] = mapped_column(String(32), nullable=False, default="OBSERVED")

    employee = relationship("IdentityEmployee")
    device = relationship("ManagedDevice")

    __table_args__ = (Index("ix_forensic_sessions_employee_started", "employee_id", "started_at"),)


class EndpointEvent(Base):
    __tablename__ = "endpoint_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("identity_employees.employee_id"), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("managed_devices.id"), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("forensic_sessions.id"), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    resource_identifier: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    source: Mapped[str] = mapped_column(String(48), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    employee = relationship("IdentityEmployee")
    device = relationship("ManagedDevice")
    forensic_session = relationship("ForensicSession")
    sharing: Mapped["FileSharingEvent | None"] = relationship(back_populates="event", uselist=False, cascade="all, delete-orphan")

    __table_args__ = (Index("ix_endpoint_employee_time", "employee_id", "event_timestamp"),)


class EndpointEventIntegrity(Base):
    __tablename__ = "endpoint_event_integrity"

    sequence: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("endpoint_events.event_id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_chain_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    chain_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)


class FileSharingEvent(Base):
    __tablename__ = "file_sharing_events"

    event_id: Mapped[str] = mapped_column(ForeignKey("endpoint_events.event_id", ondelete="CASCADE"), primary_key=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("identity_employees.employee_id"), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("managed_devices.id"), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("forensic_sessions.id"), nullable=False, index=True)
    resource_identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    file_classification: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN", index=True)
    sharing_destination: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    destination_type: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN", index=True)
    permission_status: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN")
    event_timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(24), nullable=False)

    event = relationship("EndpointEvent", back_populates="sharing")
    employee = relationship("IdentityEmployee")


class ResourceClassification(Base):
    __tablename__ = "resource_classifications"

    resource_identifier: Mapped[str] = mapped_column(String(512), primary_key=True)
    classification: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class ResourceDepartmentAccess(Base):
    __tablename__ = "resource_department_access"

    resource_identifier: Mapped[str] = mapped_column(ForeignKey("resource_classifications.resource_identifier", ondelete="CASCADE"), primary_key=True)
    department: Mapped[str] = mapped_column(String(120), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("identity_employees.employee_id"), nullable=False, index=True)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("managed_devices.id"), nullable=True, index=True)
    session_id: Mapped[str | None] = mapped_column(ForeignKey("forensic_sessions.id"), nullable=True, index=True)
    event_id: Mapped[str | None] = mapped_column(ForeignKey("endpoint_events.event_id"), nullable=True, index=True)
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    employee = relationship("IdentityEmployee")
    device = relationship("ManagedDevice")
    notes: Mapped[list["SecurityAlertNote"]] = relationship(back_populates="alert", cascade="all, delete-orphan")


class SecurityAlertNote(Base):
    __tablename__ = "security_alert_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    author_employee_id: Mapped[str] = mapped_column(String(80), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

    alert: Mapped[SecurityAlert] = relationship(back_populates="notes")


class SecurityAlertHistory(Base):
    __tablename__ = "security_alert_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_employee_id: Mapped[str] = mapped_column(String(80), nullable=False, default="SYSTEM")
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_status: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    new_status: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)


__all__ = ["ForensicSession", "EndpointEvent", "EndpointEventIntegrity", "FileSharingEvent", "ResourceClassification", "ResourceDepartmentAccess", "SecurityAlert", "SecurityAlertHistory", "SecurityAlertNote"]
