from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class EmailRecord(Base):
    __tablename__ = "emails"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    dedupe_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    source_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    source_format: Mapped[str] = mapped_column(String(12), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    sender_name: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    sender_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", index=True)
    recipient_email: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    subject: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    email_timestamp: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    reply_to: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    cc: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    headers_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    urls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    links_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    attachments_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    authentication_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    original_evidence_b64: Mapped[str] = mapped_column(Text, nullable=False)
    original_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_record_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    analysis: Mapped["EmailAnalysis"] = relationship(back_populates="email", uselist=False, cascade="all, delete-orphan")
    indicators: Mapped[list["EmailIndicator"]] = relationship(back_populates="email", cascade="all, delete-orphan")
    investigation: Mapped["EmailInvestigation"] = relationship(back_populates="email", uselist=False, cascade="all, delete-orphan")

    __table_args__ = (Index("ix_emails_sender_uploaded", "sender_email", "uploaded_at"),)


class EmailAnalysis(Base):
    __tablename__ = "email_analysis"

    email_id: Mapped[str] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), primary_key=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    threat_classification: Mapped[str] = mapped_column(String(48), nullable=False, default="No significant indicators", index=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_phishing: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_impersonation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    email: Mapped[EmailRecord] = relationship(back_populates="analysis")


class EmailIndicator(Base):
    __tablename__ = "email_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email_id: Mapped[str] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)
    code: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    points: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    email: Mapped[EmailRecord] = relationship(back_populates="indicators")

    __table_args__ = (UniqueConstraint("email_id", "code", name="uq_email_indicator_code"),)


class EmailInvestigation(Base):
    __tablename__ = "email_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email_id: Mapped[str] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    email: Mapped[EmailRecord] = relationship(back_populates="investigation")
    notes: Mapped[list["EmailInvestigationNote"]] = relationship(back_populates="investigation", cascade="all, delete-orphan")


class EmailInvestigationNote(Base):
    __tablename__ = "email_investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("email_investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    note_type: Mapped[str] = mapped_column(String(24), nullable=False, default="NOTE")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    investigation: Mapped[EmailInvestigation] = relationship(back_populates="notes")


class TrustedDomain(Base):
    __tablename__ = "trusted_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True, index=True)
    label: Mapped[str] = mapped_column(String(160), nullable=False, default="Trusted company domain")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

