"""
Deterministic free-text -> CVE similarity scoring (FR-02: Natural Language
Query, Table 8: "NL Query -> NLP Preprocessor + LLM -> Matched CVEs +
Explanation").

Confidence scores are computed with a reproducible text-similarity
algorithm (token Jaccard overlap blended with a sequence-matcher ratio) so
that ranking is deterministic and auditable, rather than letting the LLM
invent a probability. The LLM is only used afterwards to explain, in plain
language, why each already-ranked candidate is or isn't a good match (see
prompts.build_nl_match_explanation_prompt).
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher

_STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "in", "on", "of", "to", "for",
    "and", "or", "with", "via", "that", "this", "allows", "allow", "vulnerability",
    "issue", "affected", "affects", "by", "from", "as", "it", "can", "be", "which",
}


def _tokenize(text: str) -> set[str]:
    tokens = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9\-.]+", text.lower())
    return {t for t in tokens if t not in _STOPWORDS and len(t) > 2}


def similarity_score(query: str, description: str) -> float:
    query_tokens = _tokenize(query)
    desc_tokens = _tokenize(description)

    if not query_tokens or not desc_tokens:
        jaccard = 0.0
    else:
        intersection = query_tokens & desc_tokens
        union = query_tokens | desc_tokens
        jaccard = len(intersection) / len(union) if union else 0.0

    sequence_ratio = SequenceMatcher(None, query.lower(), description.lower()).ratio()

    # Weighted blend: token overlap is the primary signal for short/keyword
    # queries; sequence ratio helps when the phrasing is close to verbatim.
    score = (0.7 * jaccard) + (0.3 * sequence_ratio)
    return round(min(score, 1.0), 4)


def rank_candidates(query: str, candidates: list[dict], limit: int = 3) -> list[dict]:
    scored = []
    for candidate in candidates:
        score = similarity_score(query, candidate.get("description", ""))
        scored.append({**candidate, "confidence": score})
    scored.sort(key=lambda c: c["confidence"], reverse=True)
    return scored[:limit]
