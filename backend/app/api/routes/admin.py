"""
Administrator routes (Use Case Diagram actor "Administrator": Manage User
Accounts, Monitor Audit Logs, Configure System Settings / Patch CVE Data).
All routes require the Admin role (RBAC, FR-09).
"""
from __future__ import annotations

import datetime
import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_admin
from app.db.models import AuditLog, User
from app.db.session import get_db
from app.schemas.admin import AuditLogItem, PaginatedAuditLogs, SyncResult
from app.schemas.auth import RoleUpdateRequest, UserOut
from app.services.data_service import DataService
from app.services.nvd_client import NvdApiError, NvdClient, NvdRateLimitError, normalize_cve_record

router = APIRouter(prefix="/admin", tags=["Administration"], dependencies=[Depends(require_admin)])


@router.get("/users", response_model=list[UserOut])
async def list_users(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(User).order_by(User.created_at))).scalars().all()
    return [UserOut.model_validate(u) for u in rows]


@router.patch("/users/{user_id}/role", response_model=UserOut)
async def update_user_role(user_id: str, payload: RoleUpdateRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.role = payload.role.value
    await db.commit()
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}/deactivate", response_model=UserOut)
async def deactivate_user(user_id: str, current_user: CurrentUser, db: AsyncSession = Depends(get_db)):
    if user_id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot deactivate your own account")
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.is_active = False
    await db.commit()
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.get("/audit-logs", response_model=PaginatedAuditLogs)
async def list_audit_logs(
    db: AsyncSession = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
):
    total = (await db.execute(select(func.count()).select_from(AuditLog))).scalar_one()
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    rows = (await db.execute(stmt)).scalars().all()
    pages = max(1, math.ceil(total / page_size))
    return PaginatedAuditLogs(
        items=[AuditLogItem.model_validate(r) for r in rows], total=total, page=page, page_size=page_size, pages=pages
    )


@router.post("/sync", response_model=SyncResult)
async def trigger_nvd_sync(db: AsyncSession = Depends(get_db)):
    """FR-10: Database Sync - manually trigger an on-demand refresh of the
    local CVE cache from the NVD API (in addition to the scheduled job)."""
    data_service = DataService(db)
    nvd = NvdClient()
    try:
        recent = await nvd.get_recently_modified(hours=24, results_per_page=200)
    except NvdRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=f"NVD API rate limit reached: {exc}"
        ) from exc
    except NvdApiError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"NVD API error: {exc}") from exc

    refreshed = 0
    for raw_cve in recent:
        normalized = normalize_cve_record(raw_cve)
        await data_service._upsert_cache_row(normalized)  # noqa: SLF001 - intentional internal reuse
        refreshed += 1

    return SyncResult(
        triggered_at=datetime.datetime.now(datetime.timezone.utc),
        cves_refreshed=refreshed,
        message=f"Refreshed {refreshed} CVE record(s) modified in the last 24 hours from the NVD API.",
    )
