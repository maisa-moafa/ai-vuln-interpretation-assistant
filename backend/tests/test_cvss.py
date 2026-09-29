"""
Unit tests for the CVSS v3.1 parser/scorer (FR-03).

The Log4Shell vector is a well-known, independently published reference
value (NVD lists CVE-2021-44228 at base score 10.0), used here to verify
our from-scratch implementation of the FIRST.org base-score formula
against a real, externally verifiable data point.
"""
import pytest

from app.services.cvss import (
    InvalidCvssVectorError,
    build_cvss_breakdown,
    compute_base_score,
    looks_like_cve_id,
    looks_like_cvss_vector,
    parse_vector_string,
    severity_from_score,
)


def test_log4shell_vector_scores_as_critical_10():
    parsed = parse_vector_string("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    score, exploitability, impact = compute_base_score(parsed)
    assert score == 10.0
    assert severity_from_score(score) == "Critical"


def test_low_severity_vector():
    # AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N -> low real-world risk vector
    parsed = parse_vector_string("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    score, _, _ = compute_base_score(parsed)
    assert 0.0 <= score <= 3.9
    assert severity_from_score(score) == "Low"


def test_missing_metric_raises():
    with pytest.raises(InvalidCvssVectorError):
        parse_vector_string("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")  # missing A


def test_invalid_metric_value_raises():
    with pytest.raises(InvalidCvssVectorError):
        parse_vector_string("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_build_cvss_breakdown_includes_plain_language_for_every_metric():
    breakdown = build_cvss_breakdown("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert len(breakdown.metrics) == 8
    assert all(m.explanation and m.explanation != "No plain-language mapping available." for m in breakdown.metrics)
    assert breakdown.severity in {"Low", "Medium", "High", "Critical"}


@pytest.mark.parametrize(
    "text,expected",
    [
        ("CVE-2024-1234", True),
        ("cve-2021-44228", True),
        ("SQL injection in login form", False),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", False),
    ],
)
def test_looks_like_cve_id(text, expected):
    assert looks_like_cve_id(text) is expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", True),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", True),
        ("CVE-2024-1234", False),
        ("path traversal in apache", False),
    ],
)
def test_looks_like_cvss_vector(text, expected):
    assert looks_like_cvss_vector(text) is expected
