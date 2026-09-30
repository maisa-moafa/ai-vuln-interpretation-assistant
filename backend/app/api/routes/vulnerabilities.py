"""
Vulnerability interpretation routes - the primary functional surface of
the system (FR-01 through FR-07).
"""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser
from app.core.crypto import encrypt_str
from app.db.models import QueryHistory
from app.db.session import get_db
from app.schemas.vulnerability import (
    AnalyzeRequest,
    CveMatch,
    CvssExplainRequest,
    InterpretationReport,
    OwaspCategoryOption,
    OwaspExplainRequest,
    OwaspMapping,
    QueryType,
    SearchRequest,
    SearchResponse,
)
from app.services import owasp, prompts
from app.services.ai_engine import AIEngineError, get_ai_engine
from app.services.audit import record_audit_event
from app.services.cvss import InvalidCvssVectorError, build_cvss_breakdown
from app.services.data_service import DataService
from app.services.nvd_client import NvdApiError, NvdNotFoundError, NvdRateLimitError
from app.services.report_generator import ReportGenerationError, generate_interpretation, generate_nl_matches

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])

QUICK_EXAMPLES = [
    {"cve_id": "CVE-2024-1234", "label": "Apache Path Traversal"},
    {"cve_id": "CVE-2023-44487", "label": "HTTP/2 Rapid Reset - DoS"},
    {"cve_id": "CVE-2021-44228", "label": "Log4Shell RCE"},
]


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/quick-examples")
async def quick_examples():
    return QUICK_EXAMPLES


@router.post("/cvss/explain")
async def explain_cvss(payload: CvssExplainRequest, current_user: CurrentUser):
    try:
        return build_cvss_breakdown(payload.cvss_vector)
    except InvalidCvssVectorError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.get("/owasp/categories", response_model=list[OwaspCategoryOption])
async def list_owasp_categories(current_user: CurrentUser):
    """Table 8, input type 5: lets the frontend populate a direct OWASP
    Top 10:2021 category picker, independent of any CVE."""
    return [
        OwaspCategoryOption(category_id=cat.category_id, category_name=cat.category_name)
        for cat in owasp.OWASP_TOP_10_2021.values()
    ]


@router.post("/owasp/explain", response_model=OwaspMapping)
async def explain_owasp_category(
    payload: OwaspExplainRequest,
    current_user: CurrentUser,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Table 8, input type 5: 'OWASP Category -> OWASP Mapper + LLM ->
    Category Analysis', selected directly by the user rather than derived
    from a CVE's CWE (that automatic derivation already exists in the
    /analyze pipeline - see report_generator.py)."""
    normalized = payload.category_id.upper().replace(":2021", "").strip()
    category = owasp.OWASP_TOP_10_2021.get(normalized)
    if category is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown OWASP Top 10:2021 category id: '{payload.category_id}'",
        )

    started = time.perf_counter()
    ai_engine = get_ai_engine()
    system_prompt, user_prompt = prompts.build_owasp_category_standalone_prompt(
        category.category_name, category.category_id
    )
    try:
        completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=300)
    except AIEngineError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    await record_audit_event(
        db,
        "owasp_category_explained",
        user_id=current_user.id,
        user_email=current_user.email,
        resource=f"vulnerabilities/owasp/explain:{category.category_id}",
        method="POST",
        path=str(request.url.path),
        status_code=200,
        ip_address=_client_ip(request),
        detail={"category_id": category.category_id},
        duration_ms=int((time.perf_counter() - started) * 1000),
    )

    return OwaspMapping(
        category_id=category.category_id,
        category_name=category.category_name,
        explanation=completion.text,
    )


@router.post("/search", response_model=SearchResponse)
async def search_vulnerabilities(
    payload: SearchRequest,
    current_user: CurrentUser,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    data_service = DataService(db)
    ai_engine = get_ai_engine()
    started = time.perf_counter()
    try:
        matches: list[CveMatch] = await generate_nl_matches(data_service, ai_engine, payload.query, payload.limit)
    except (NvdApiError, NvdRateLimitError) as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"NVD API error: {exc}") from exc

    await record_audit_event(
        db,
        "vulnerability_search",
        user_id=current_user.id,
        user_email=current_user.email,
        resource="vulnerabilities/search",
        method="POST",
        path=str(request.url.path),
        status_code=200,
        ip_address=_client_ip(request),
        detail={"query": payload.query, "results": len(matches)},
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return SearchResponse(query=payload.query, matches=matches)


@router.post("/analyze", response_model=InterpretationReport)
async def analyze_vulnerability(
    payload: AnalyzeRequest,
    current_user: CurrentUser,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    data_service = DataService(db)
    ai_engine = get_ai_engine()
    started = time.perf_counter()

    try:
        report = await generate_interpretation(
            data_service,
            ai_engine,
            payload.query,
            payload.technology_stack,
            payload.analysis_depth,
            payload.include_owasp_mapping,
        )
    except NvdNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NvdRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=f"NVD API rate limit reached: {exc}"
        ) from exc
    except NvdApiError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"NVD API error: {exc}") from exc
    except ReportGenerationError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (AIEngineError,) as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    history_row = QueryHistory(
        id=report.id,
        user_id=current_user.id,
        query_type=report.query_type.value,
        query_input=payload.query,
        cve_id=report.cve_id,
        technology_stack=payload.technology_stack,
        analysis_depth=payload.analysis_depth.value,
        owasp_included=payload.include_owasp_mapping,
        result_json=encrypt_str(json.dumps(report.model_dump(mode="json"))),
        severity_summary=report.severity_summary,
        technical_analysis=report.technical_analysis,
        remediation_guide=report.remediation_guide,
        cvss_base_score=report.cvss.base_score if report.cvss else None,
        cvss_severity=report.cvss.severity if report.cvss else None,
        owasp_category=report.owasp_mapping.category_id if report.owasp_mapping else None,
        response_time_ms=report.response_time_ms,
    )
    db.add(history_row)
    await db.commit()

    await record_audit_event(
        db,
        "vulnerability_analyzed",
        user_id=current_user.id,
        user_email=current_user.email,
        resource=f"vulnerabilities/analyze:{report.cve_id or 'cvss-vector'}",
        method="POST",
        path=str(request.url.path),
        status_code=200,
        ip_address=_client_ip(request),
        detail={
            "query_type": report.query_type.value,
            "cve_id": report.cve_id,
            "analysis_depth": payload.analysis_depth.value,
        },
        duration_ms=int((time.perf_counter() - started) * 1000),
    )

    return report
