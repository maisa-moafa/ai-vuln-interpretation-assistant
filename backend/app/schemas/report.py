from __future__ import annotations

from enum import Enum


class ExportFormat(str, Enum):
    PDF = "pdf"
    JSON = "json"
