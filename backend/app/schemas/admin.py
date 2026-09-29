from __future__ import annotations

import datetime
from typing import Any, Optional

from pydantic import BaseModel

from app.schemas.auth import UserOut


class AuditLogItem(BaseModel):
    id: str
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    action: str
    resource: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status_code: Optional[int] = None
    ip_address: Optional[str] = None
    detail: dict[str, Any] = {}
    duration_ms: Optional[int] = None
    created_at: datetime.datetime

    model_config = {"from_attributes": True}


class PaginatedAuditLogs(BaseModel):
    items: list[AuditLogItem]
    total: int
    page: int
    page_size: int
    pages: int


class PaginatedUsers(BaseModel):
    items: list[UserOut]
    total: int


class SyncResult(BaseModel):
    triggered_at: datetime.datetime
    cves_refreshed: int
    message: str
