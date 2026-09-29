"""
Audit trail service (Layer 5: Logging & Audit Service).
"""
from __future__ import annotations

from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging_config import get_logger
from app.db.models import AuditLog

logger = get_logger(__name__)


async def record_audit_event(
    db: AsyncSession,
    action: str,
    *,
    user_id: Optional[str] = None,
    user_email: Optional[str] = None,
    resource: Optional[str] = None,
    method: Optional[str] = None,
    path: Optional[str] = None,
    status_code: Optional[int] = None,
    ip_address: Optional[str] = None,
    detail: Optional[dict[str, Any]] = None,
    duration_ms: Optional[int] = None,
) -> None:
    entry = AuditLog(
        user_id=user_id,
        user_email=user_email,
        action=action,
        resource=resource,
        method=method,
        path=path,
        status_code=status_code,
        ip_address=ip_address,
        detail=detail or {},
        duration_ms=duration_ms,
    )
    db.add(entry)
    await db.commit()
    logger.info(
        "audit_event",
        action=action,
        user_email=user_email,
        resource=resource,
        status_code=status_code,
        duration_ms=duration_ms,
    )
