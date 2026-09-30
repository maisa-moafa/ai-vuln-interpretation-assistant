"""
Report Generator - orchestrates pipeline stages S4 (Context Assembly),
S5 (LLM Processing) and S6 (Output Formatting) from report Table 9.

This is the module the /vulnerabilities/analyze endpoint delegates to. It
ties together the Data Service Layer (NVD + cache), the CVSS parser, the
OWASP mapper, and the Core AI Engine to build a complete
`InterpretationReport`.
"""
from __future__ import annotations

import datetime
import time
import uuid

from app.core.logging_config import get_logger
from app.schemas.vulnerability import (
    AnalysisDepth,
    CveMatch,
    CvssBreakdown,
    CweInfo,
    InterpretationReport,
    OwaspMapping,
    QueryType,
    ReferenceLink,
)
from app.services import owasp, prompts
from app.services.ai_engine import AIEngine
from app.services.cvss import build_cvss_breakdown, looks_like_cve_id, looks_like_cvss_vector
from app.services.data_service import DataService
from app.services.matching import rank_candidates
from app.services.nvd_client import NvdNotFoundError

logger = get_logger(__name__)


class ReportGenerationError(Exception):
    pass


def classify_query(query: str) -> QueryType:
    if looks_like_cve_id(query):
        return QueryType.CVE_ID
    if looks_like_cvss_vector(query):
        return QueryType.CVSS_VECTOR
    return QueryType.NL_QUERY


async def _resolve_cve_context(
    data_service: DataService, query: str, query_type: QueryType
) -> tuple[dict, QueryType]:
    if query_type == QueryType.CVE_ID:
        record, _source = await data_service.get_cve(query)
        return record, query_type

    if query_type == QueryType.NL_QUERY:
        candidates = await data_service.search_cves(query, limit=10)
        if not candidates:
            raise ReportGenerationError(
                "No CVE records were found in the NVD database matching this description."
            )
        ranked = rank_candidates(query, candidates, limit=1)
        return ranked[0], QueryType.NL_QUERY

    raise ReportGenerationError("A raw CVSS vector alone does not identify a specific CVE record.")


async def generate_nl_matches(data_service: DataService, ai_engine: AIEngine, query: str, limit: int) -> list[CveMatch]:
    candidates = await data_service.search_cves(query, limit=max(limit * 3, 10))
    ranked = rank_candidates(query, candidates, limit=limit)

    if ranked:
        system_prompt, user_prompt = prompts.build_nl_match_explanation_prompt(query, ranked)
        try:
            completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=400)
            explanations = _split_numbered_list(completion.text, len(ranked))
        except Exception as exc:  # noqa: BLE001
            logger.warning("nl_match_explanation_failed", error=str(exc))
            explanations = [None] * len(ranked)
    else:
        explanations = []

    matches = []
    for idx, candidate in enumerate(ranked):
        description = candidate["description"]
        if idx < len(explanations) and explanations[idx]:
            description = f"{description[:280]}  |  Why it matches: {explanations[idx]}"
        matches.append(
            CveMatch(
                cve_id=candidate["cve_id"],
                description=description,
                cvss_base_score=candidate.get("cvss_base_score"),
                cvss_severity=candidate.get("cvss_severity"),
                confidence=candidate["confidence"],
                published_date=_parse_dt(candidate.get("published_date")),
            )
        )
    return matches


def _split_numbered_list(text: str, expected: int) -> list[str]:
    import re

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    items = []
    for line in lines:
        match = re.match(r"^\d+[.)]\s*(.+)$", line)
        items.append(match.group(1) if match else line)
    while len(items) < expected:
        items.append("")
    return items[:expected]


def _parse_dt(value) -> datetime.datetime | None:
    if not value:
        return None
    if isinstance(value, datetime.datetime):
        return value
    try:
        return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


async def generate_interpretation(
    data_service: DataService,
    ai_engine: AIEngine,
    query: str,
    technology_stack: str | None,
    analysis_depth: AnalysisDepth,
    include_owasp_mapping: bool,
) -> InterpretationReport:
    start = time.perf_counter()
    query_type = classify_query(query)

    if query_type == QueryType.CVSS_VECTOR:
        cvss_breakdown = build_cvss_breakdown(query)
        cve_context = {
            "cve_id": None,
            "description": "User-submitted CVSS vector (not tied to a specific catalogued CVE).",
            "cvss_version": cvss_breakdown.version,
            "cvss_vector": cvss_breakdown.vector,
            "cvss_base_score": cvss_breakdown.base_score,
            "cvss_severity": cvss_breakdown.severity,
            "cwe_ids": [],
            "cpe_configurations": [],
        }
        title = f"CVSS Vector Analysis ({cvss_breakdown.severity}, {cvss_breakdown.base_score}/10)"
        owasp_mapping = None
        cwe_info = None
        references: list[ReferenceLink] = []
        raw_nvd_metadata = None
    else:
        cve_context, resolved_type = await _resolve_cve_context(data_service, query, query_type)
        query_type = resolved_type
        cvss_breakdown = None
        # build_cvss_breakdown only understands CVSS v3.x vectors (FR-03,
        # Table 7 NFR-02 both name CVSS v3.1 specifically) - but a very
        # large share of real NVD records, especially anything from before
        # ~2015, only ever received a CVSS v2 score (a structurally
        # different vector: "AV:N/AC:L/Au:N/C:P/I:N/A:N", no PR/UI/S
        # fields at all) and NVD does not retroactively rescore old CVEs to
        # v3.1. normalize_cve_record's version-priority fallback (v3.1 ->
        # v3.0 -> v2.0, see nvd_client.py) means cvss_version can genuinely
        # be "2.0" here. Live testing surfaced this: searching a real
        # 2006-era CVE and opening its full report threw an unhandled
        # InvalidCvssVectorError (missing PR/UI/S) that took the whole
        # /analyze request down with a 500, for a case that isn't a data
        # error at all - it's just an older CVE. Skip our own v3-specific
        # metric breakdown for those instead of crashing; the AI-generated
        # severity_summary still gets the CVE's real score/severity from
        # NVD via _context_block() below, just without the per-metric
        # table this function builds only for v3.x.
        cvss_version = str(cve_context.get("cvss_version") or "")
        if cve_context.get("cvss_vector") and cvss_version.startswith("3"):
            try:
                cvss_breakdown = build_cvss_breakdown(
                    cve_context["cvss_vector"], precomputed_score=cve_context.get("cvss_base_score")
                )
            except Exception as exc:  # noqa: BLE001
                # Defense in depth: even a vector NVD labeled v3.x could be
                # malformed in some edge case we haven't seen. Missing the
                # metric breakdown is a minor UI omission; a 500 for the
                # whole report is not an acceptable trade for it.
                logger.warning(
                    "cvss_breakdown_failed",
                    cve_id=cve_context.get("cve_id"),
                    cvss_vector=cve_context.get("cvss_vector"),
                    error=str(exc),
                )
        elif cve_context.get("cvss_vector"):
            logger.info(
                "cvss_breakdown_skipped_non_v3",
                cve_id=cve_context.get("cve_id"),
                cvss_version=cvss_version or "unknown",
            )
        title = f"{cve_context['cve_id']} Interpretation Report"

        owasp_mapping = None
        cwe_info = None
        if include_owasp_mapping and cve_context.get("cwe_ids"):
            mapped = owasp.map_first_known_cwe(cve_context["cwe_ids"])
            if mapped:
                cwe_id, category = mapped
                cwe_info = CweInfo(cwe_id=cwe_id)
                cve_context["owasp_category"] = f"{category.category_id} - {category.category_name}"
                system_prompt, user_prompt = prompts.build_owasp_category_prompt(
                    category.category_name, category.category_id, cve_context
                )
                try:
                    completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=250)
                    explanation = completion.text
                except Exception as exc:  # noqa: BLE001
                    logger.warning("owasp_explanation_failed", error=str(exc))
                    explanation = (
                        f"This CVE is classified under {cwe_id}, which the OWASP Top 10:2021 maps "
                        f"to the '{category.category_name}' category."
                    )
                owasp_mapping = OwaspMapping(
                    category_id=category.category_id,
                    category_name=category.category_name,
                    explanation=explanation,
                )

        references = [
            ReferenceLink(url=r.get("url", ""), source=r.get("source"), tags=r.get("tags", []))
            for r in cve_context.get("references", [])
            if r.get("url")
        ][:10]
        raw_nvd_metadata = {
            "published": str(cve_context.get("published_date")) if cve_context.get("published_date") else None,
            "last_modified": str(cve_context.get("last_modified_date"))
            if cve_context.get("last_modified_date")
            else None,
            "cpe_configurations": cve_context.get("cpe_configurations", [])[:10],
        }

    severity_summary = ""
    technical_analysis = ""
    remediation_guide = ""

    if analysis_depth in (AnalysisDepth.SUMMARY, AnalysisDepth.FULL, AnalysisDepth.REMEDIATION):
        system_prompt, user_prompt = prompts.build_severity_prompt(cve_context, cvss_breakdown)
        completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=350)
        severity_summary = completion.text
        ai_provider, ai_model = completion.provider, completion.model

    if analysis_depth == AnalysisDepth.FULL:
        system_prompt, user_prompt = prompts.build_technical_analysis_prompt(cve_context, technology_stack)
        completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=600)
        technical_analysis = completion.text

    if analysis_depth in (AnalysisDepth.FULL, AnalysisDepth.REMEDIATION):
        system_prompt, user_prompt = prompts.build_remediation_prompt(cve_context, technology_stack)
        completion = await ai_engine.complete(system_prompt, user_prompt, max_tokens=500)
        remediation_guide = completion.text

    elapsed_ms = int((time.perf_counter() - start) * 1000)

    return InterpretationReport(
        id=str(uuid.uuid4()),
        cve_id=cve_context.get("cve_id"),
        title=title,
        query_type=query_type,
        technology_stack=technology_stack,
        analysis_depth=analysis_depth,
        cvss=cvss_breakdown,
        severity_summary=severity_summary or "Not requested for this analysis depth.",
        technical_analysis=technical_analysis or "Not requested for this analysis depth (select 'Full Analysis').",
        remediation_guide=remediation_guide or "Not requested for this analysis depth.",
        owasp_mapping=owasp_mapping,
        cwe=cwe_info,
        references=references,
        ai_provider=ai_provider,
        ai_model=ai_model,
        response_time_ms=elapsed_ms,
        generated_at=datetime.datetime.now(datetime.timezone.utc),
        raw_nvd_metadata=raw_nvd_metadata,
    )
