"""
Query history & report export routes (FR-08: Query History, FR-07: Export
Report).
"""
from __future__ import annotations

import json
import math

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.crypto import decrypt_str
from app.core.security import Role
from app.db.models import QueryHistory
from app.db.session import get_db
from app.schemas.report import ExportFormat
from app.schemas.vulnerability import InterpretationReport, PaginatedHistory
from app.services.pdf_export import render_report_pdf

router = APIRouter(prefix="/history", tags=["Query History"])


@router.get("", response_model=PaginatedHistory)
async def list_history(
    current_user: CurrentUser,
    db: AsyncSession = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    search: str | None = Query(default=None, max_length=255),
):
    stmt = select(QueryHistory)
    count_stmt = select(func.count()).select_from(QueryHistory)

    # Analysts/Viewers see only their own history; Admins can see everyone's.
    if Role(current_user.role) != Role.ADMIN:
        stmt = stmt.where(QueryHistory.user_id == current_user.id)
        count_stmt = count_stmt.where(QueryHistory.user_id == current_user.id)

    if search:
        like_pattern = f"%{search}%"
        condition = or_(QueryHistory.cve_id.ilike(like_pattern), QueryHistory.query_input.ilike(like_pattern))
        stmt = stmt.where(condition)
        count_stmt = count_stmt.where(condition)

    total = (await db.execute(count_stmt)).scalar_one()

    stmt = stmt.order_by(QueryHistory.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    rows = (await db.execute(stmt)).scalars().all()

    pages = max(1, math.ceil(total / page_size))
    return PaginatedHistory(items=list(rows), total=total, page=page, page_size=page_size, pages=pages)


async def _get_owned_report(report_id: str, current_user: CurrentUser, db: AsyncSession) -> QueryHistory:
    result = await db.execute(select(QueryHistory).where(QueryHistory.id == report_id))
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    if Role(current_user.role) != Role.ADMIN and row.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not own this report")
    return row


def _load_report(row: QueryHistory) -> InterpretationReport:
    """result_json is stored AES-256-GCM encrypted (NFR-05) - see
    app/core/crypto.py. decrypt_str transparently passes through any
    pre-encryption plaintext row, so this also works on older data."""
    return InterpretationReport.model_validate(json.loads(decrypt_str(row.result_json)))


@router.get("/{report_id}", response_model=InterpretationReport)
async def get_history_item(report_id: str, current_user: CurrentUser, db: AsyncSession = Depends(get_db)):
    row = await _get_owned_report(report_id, current_user, db)
    return _load_report(row)


@router.get("/{report_id}/export")
async def export_report(
    report_id: str,
    current_user: CurrentUser,
    format: ExportFormat = Query(default=ExportFormat.JSON),
    db: AsyncSession = Depends(get_db),
):
    row = await _get_owned_report(report_id, current_user, db)
    report = _load_report(row)

    if format == ExportFormat.JSON:
        return Response(
            content=report.model_dump_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{report.cve_id or report.id}.json"'},
        )

    pdf_bytes = render_report_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report.cve_id or report.id}.pdf"'},
    )
