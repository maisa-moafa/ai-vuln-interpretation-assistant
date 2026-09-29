"""
CVSS v3.1 vector parser and plain-language explainer (FR-03, Table 8: "CVSS
Vector -> CVSS Parser + LLM -> Metric Explanation").

This module implements the *actual* CVSS v3.1 base-score formula as
published by FIRST.org (https://www.first.org/cvss/v3.1/specification-document)
rather than trusting only the score supplied by NVD, so the system can also
score vectors that arrive without a precomputed base score (e.g. a vector
typed directly into the Query Input Screen).
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

from app.schemas.vulnerability import CvssBreakdown, CvssMetricExplanation

# ---------------------------------------------------------------------------
# Metric weight tables (CVSS v3.1 specification, section 7)
# ---------------------------------------------------------------------------

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.00}

_METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

_METRIC_NAMES = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality Impact",
    "I": "Integrity Impact",
    "A": "Availability Impact",
}

_VALUE_LABELS = {
    "AV": {"N": "Network", "A": "Adjacent Network", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"H": "High", "L": "Low", "N": "None"},
    "I": {"H": "High", "L": "Low", "N": "None"},
    "A": {"H": "High", "L": "Low", "N": "None"},
}

_PLAIN_LANGUAGE = {
    ("AV", "N"): "The attacker can exploit this vulnerability remotely over a network, "
    "without needing physical or local access to the vulnerable system.",
    ("AV", "A"): "The attacker must be on the same physical or logical network segment "
    "(e.g. the same Wi-Fi or Bluetooth range) as the target.",
    ("AV", "L"): "The attacker needs local access to the system, such as a local shell "
    "session or the ability to run code on the machine.",
    ("AV", "P"): "The attacker requires physical access to the device, such as plugging "
    "in a USB drive or accessing an exposed port.",
    ("AC", "L"): "No special conditions or timing need to align — exploitation is "
    "straightforward and reliably repeatable.",
    ("AC", "H"): "Successful exploitation depends on conditions outside the attacker's "
    "control, such as winning a race condition or bypassing existing mitigations.",
    ("PR", "N"): "The attacker does not need any account or prior authentication to "
    "exploit the vulnerability.",
    ("PR", "L"): "The attacker needs basic, low-privileged user credentials on the "
    "target system before this can be exploited.",
    ("PR", "H"): "The attacker needs administrative or otherwise highly privileged "
    "access before this vulnerability becomes exploitable.",
    ("UI", "N"): "No action from a legitimate user is required — the attack can succeed "
    "entirely on its own.",
    ("UI", "R"): "A legitimate user must take some action (e.g. opening a file or "
    "clicking a link) for the attack to succeed.",
    ("S", "U"): "The impact stays confined to the vulnerable component itself.",
    ("S", "C"): "A successful exploit can affect resources beyond the vulnerable "
    "component's own security scope (e.g. escape a sandbox or container).",
    ("C", "H"): "An attacker can read all data on the affected component, including "
    "highly sensitive information, with no restriction.",
    ("C", "L"): "An attacker gains access to some restricted information, but the "
    "exposure is limited in scope or sensitivity.",
    ("C", "N"): "There is no loss of confidentiality — no data is disclosed.",
    ("I", "H"): "An attacker can modify any data on the affected component completely "
    "and without restriction, undermining its integrity entirely.",
    ("I", "L"): "An attacker can modify some data, but cannot control the full scope or "
    "consequence of the modification.",
    ("I", "N"): "There is no loss of integrity — data cannot be altered by the attacker.",
    ("A", "H"): "The attacker can fully deny access to the affected resource, e.g. by "
    "crashing the service or exhausting all of its resources.",
    ("A", "L"): "The attacker can somewhat reduce performance or availability, but "
    "cannot completely deny the service.",
    ("A", "N"): "There is no impact to availability — the resource keeps functioning "
    "normally.",
}

_SEVERITY_BANDS = (
    (0.0, 0.0, "None"),
    (0.1, 3.9, "Low"),
    (4.0, 6.9, "Medium"),
    (7.0, 8.9, "High"),
    (9.0, 10.0, "Critical"),
)


class InvalidCvssVectorError(ValueError):
    pass


@dataclass
class ParsedCvssVector:
    version: str
    metrics: dict[str, str]


def severity_from_score(score: float) -> str:
    for low, high, label in _SEVERITY_BANDS:
        if low <= score <= high:
            return label
    return "Unknown"


def _roundup(value: float) -> float:
    """CVSS v3.1 spec Roundup() function: round up to nearest 0.1."""
    int_value = round(value * 100000)
    if int_value % 10000 == 0:
        return int_value / 100000
    return (math.floor(int_value / 10000) + 1) / 10


def parse_vector_string(vector: str) -> ParsedCvssVector:
    vector = vector.strip()
    version = "3.1"
    body = vector
    version_match = re.match(r"^CVSS:(\d\.\d)/(.+)$", vector)
    if version_match:
        version = version_match.group(1)
        body = version_match.group(2)

    metrics: dict[str, str] = {}
    for part in body.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise InvalidCvssVectorError(f"Malformed CVSS metric segment: '{part}'")
        key, value = part.split(":", 1)
        metrics[key.upper()] = value.upper()

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - metrics.keys()
    if missing:
        raise InvalidCvssVectorError(
            f"CVSS vector is missing required base metrics: {', '.join(sorted(missing))}"
        )

    for key in required:
        valid_values = _VALUE_LABELS[key].keys()
        if metrics[key] not in valid_values:
            raise InvalidCvssVectorError(
                f"Invalid value '{metrics[key]}' for metric {key}; expected one of {sorted(valid_values)}"
            )

    return ParsedCvssVector(version=version, metrics=metrics)


def compute_base_score(parsed: ParsedCvssVector) -> tuple[float, float, float]:
    """Returns (base_score, exploitability_subscore, impact_subscore)."""
    m = parsed.metrics
    scope_changed = m["S"] == "C"

    av = _AV_WEIGHTS[m["AV"]]
    ac = _AC_WEIGHTS[m["AC"]]
    pr = (_PR_WEIGHTS_CHANGED if scope_changed else _PR_WEIGHTS_UNCHANGED)[m["PR"]]
    ui = _UI_WEIGHTS[m["UI"]]
    c = _CIA_WEIGHTS[m["C"]]
    i = _CIA_WEIGHTS[m["I"]]
    a = _CIA_WEIGHTS[m["A"]]

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif scope_changed:
        base_score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = _roundup(min(impact + exploitability, 10.0))

    return round(base_score, 1), round(exploitability, 1), round(max(impact, 0.0), 1)


def build_cvss_breakdown(vector: str, precomputed_score: float | None = None) -> CvssBreakdown:
    parsed = parse_vector_string(vector)
    base_score, exploitability, impact = compute_base_score(parsed)
    score_to_use = precomputed_score if precomputed_score is not None else base_score

    metric_explanations: list[CvssMetricExplanation] = []
    for code in _METRIC_ORDER:
        value = parsed.metrics[code]
        metric_explanations.append(
            CvssMetricExplanation(
                code=code,
                name=_METRIC_NAMES[code],
                value=value,
                value_label=_VALUE_LABELS[code][value],
                explanation=_PLAIN_LANGUAGE.get((code, value), "No plain-language mapping available."),
            )
        )

    return CvssBreakdown(
        version=parsed.version,
        vector=vector if vector.startswith("CVSS:") else f"CVSS:{parsed.version}/{vector}",
        base_score=score_to_use,
        severity=severity_from_score(score_to_use),
        metrics=metric_explanations,
        exploitability_subscore=exploitability,
        impact_subscore=impact,
    )


def looks_like_cvss_vector(text: str) -> bool:
    text = text.strip().upper()
    if text.startswith("CVSS:"):
        return True
    return bool(re.match(r"^AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]", text))


def looks_like_cve_id(text: str) -> bool:
    return bool(re.match(r"^CVE-\d{4}-\d{4,}$", text.strip().upper()))
