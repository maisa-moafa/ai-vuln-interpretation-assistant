"""
SQLAlchemy ORM models backing Layer 4 (Data Service Layer) and
Layer 5 (Logging & Audit Service).

Tables:
  users            -> FR-09 User Authentication / RBAC
  cve_cache        -> Local PostgreSQL cache of NVD records (TTL 24h, FR-10)
  query_history    -> FR-08 Query History (also doubles as the persisted
                       "Report" entity referenced by the export endpoints)
  audit_logs       -> Layer 5 audit trail (every request logged)
"""
from __future__ import annotations

import datetime
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.security import Role
from app.db.base import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default=Role.ANALYST.value, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    query_history: Mapped[list["QueryHistory"]] = relationship(back_populates="user")


class CVECache(Base):
    """Local cache of NVD CVE records. Primary key is the CVE ID itself."""

    __tablename__ = "cve_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cvss_version: Mapped[str] = mapped_column(String(10), nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(128), nullable=True)
    cvss_base_score: Mapped[float] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str] = mapped_column(String(20), nullable=True)
    cwe_ids: Mapped[list] = mapped_column(JSON, default=list)
    cpe_configurations: Mapped[list] = mapped_column(JSON, default=list)
    references: Mapped[list] = mapped_column(JSON, default=list)
    published_date: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    last_modified_date: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    cached_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    def is_expired(self, ttl_seconds: int) -> bool:
        cached_at = self.cached_at
        if cached_at.tzinfo is None:
            cached_at = cached_at.replace(tzinfo=datetime.timezone.utc)
        age = (_utcnow() - cached_at).total_seconds()
        return age > ttl_seconds


class QueryHistory(Base):
    """A stored interpretation report; also the FR-08 query-history record."""

    __tablename__ = "query_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False, index=True)

    query_type: Mapped[str] = mapped_column(String(20), nullable=False)  # cve_id | nl_query | cvss_vector
    query_input: Mapped[str] = mapped_column(Text, nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=True, index=True)
    technology_stack: Mapped[str] = mapped_column(String(255), nullable=True)
    analysis_depth: Mapped[str] = mapped_column(String(20), default="full")  # summary|full|remediation
    owasp_included: Mapped[bool] = mapped_column(Boolean, default=True)

    # AES-256-GCM encrypted at the application layer (NFR-05) - see
    # app/core/crypto.py. Stored as Text (an "enc:<base64>" token), not JSON,
    # because the ciphertext is opaque bytes, not a queryable JSON document.
    # Decrypt with app.core.crypto.decrypt_str before json.loads().
    result_json: Mapped[str] = mapped_column(Text, nullable=True)
    severity_summary: Mapped[str] = mapped_column(Text, nullable=True)
    technical_analysis: Mapped[str] = mapped_column(Text, nullable=True)
    remediation_guide: Mapped[str] = mapped_column(Text, nullable=True)
    cvss_base_score: Mapped[float] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str] = mapped_column(String(20), nullable=True)
    owasp_category: Mapped[str] = mapped_column(String(64), nullable=True)

    response_time_ms: Mapped[int] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    user: Mapped["User"] = relationship(back_populates="query_history")


class AuditLog(Base):
    """Layer 5: audit trail - one row per API interaction of interest."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), nullable=True, index=True)
    user_email: Mapped[str] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(255), nullable=True)
    method: Mapped[str] = mapped_column(String(10), nullable=True)
    path: Mapped[str] = mapped_column(String(255), nullable=True)
    status_code: Mapped[int] = mapped_column(Integer, nullable=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
