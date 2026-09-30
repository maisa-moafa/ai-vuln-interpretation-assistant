"""
Parametrized coverage tests over the multi-CVE fixture set
(tests/fixture_cves.py), exercising FR-01 (CVE ID lookup), FR-03 (CVSS
severity interpretation), and FR-06 (OWASP mapping) against every entry -
real and synthetic - in that set, instead of only the single Log4Shell
record the suite used to check.

Report section 3.16 describes a 50-CVE functional test suite. This file's
parametrized cases run against the fixture set's real count (see
tests/fixture_cves.py's module docstring for why that count is honestly
smaller than 50, not padded to look like it) - the point of this file is
breadth across severity bands and OWASP categories, not a specific number
of cases.
"""
import pytest

from tests.fixture_cves import ALL_CVES, SYNTHETIC_CVES_V2

pytestmark = pytest.mark.asyncio

ALL_CVE_IDS = [c["id"] for c in ALL_CVES]
V2_ONLY_CVE_IDS = {c["id"] for c in SYNTHETIC_CVES_V2}


@pytest.mark.parametrize("cve_id", ALL_CVE_IDS)
async def test_analyze_returns_valid_report_for_every_fixture(
    cve_id, app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    """FR-01 + FR-03: every fixture CVE, across every severity band, must
    resolve to a full interpretation report without the request itself
    failing (no 500). For the CVSS-v2-only fixture (CVE-2023-90011), a null
    `cvss` breakdown is the *correct* outcome, not a bug - see
    test_cvss_v2_only_record_does_not_crash below and the comments in
    app/services/report_generator.py; every v3.1-scored fixture must still
    get a full per-metric breakdown."""
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={"query": cve_id, "analysis_depth": "full", "include_owasp_mapping": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cve_id"] == cve_id
    assert body["severity_summary"]
    assert body["technical_analysis"]
    assert body["remediation_guide"]

    cvss = body["cvss"]
    if cve_id in V2_ONLY_CVE_IDS:
        assert cvss is None
    else:
        assert cvss is not None
        assert 0.0 <= cvss["base_score"] <= 10.0
        assert cvss["severity"] in ("Critical", "High", "Medium", "Low")


async def test_cvss_v2_only_record_does_not_crash(
    app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    """Regression test for the live-tested bug: clicking through to a full
    report for an old, real-shaped NVD record that only ever received a
    CVSS v2 score (no v3.1/v3.0 metric at all) used to raise an uncaught
    InvalidCvssVectorError inside generate_interpretation() - because
    build_cvss_breakdown() only understands v3.x vectors - which FastAPI's
    default exception handler turned into a bare 500 ("An unexpected error
    occurred. It has been logged for investigation.") for the *entire*
    request, not just a missing CVSS table. The fix (report_generator.py)
    version-gates the v3-only breakdown call instead of crashing. This test
    would have failed (500, not 200) before that fix."""
    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={"query": "CVE-2023-90011", "analysis_depth": "full", "include_owasp_mapping": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cve_id"] == "CVE-2023-90011"
    # The whole point of the fix: no per-metric v3 breakdown for a v2-only
    # record, but everything else in the report still renders normally.
    assert body["cvss"] is None
    assert body["severity_summary"]
    assert body["technical_analysis"]
    assert body["remediation_guide"]


@pytest.mark.parametrize("cve_id", ALL_CVE_IDS)
async def test_owasp_mapping_matches_fixture_expectation(
    cve_id, app_client, auth_headers, mock_nvd_client, mock_ai_engine, mock_cache
):
    """FR-06: every fixture whose CWE is in the OWASP mapping table must
    return that exact category; the one fixture without a mapped CWE
    (Heartbleed / CWE-125, which genuinely has no OWASP Top 10:2021 CWE
    mapping) must return none rather than a guessed one."""
    fixture = next(c for c in ALL_CVES if c["id"] == cve_id)
    cwe_ids = [
        d["value"]
        for w in fixture["weaknesses"]
        for d in w["description"]
        if d.get("lang") == "en"
    ]

    from app.services.owasp import map_first_known_cwe

    expected = map_first_known_cwe(cwe_ids)

    response = await app_client.post(
        "/api/vulnerabilities/analyze",
        headers=auth_headers,
        json={"query": cve_id, "analysis_depth": "summary", "include_owasp_mapping": True},
    )
    assert response.status_code == 200, response.text
    owasp_mapping = response.json()["owasp_mapping"]

    if expected is None:
        assert owasp_mapping is None
    else:
        _cwe_id, category = expected
        assert owasp_mapping is not None
        assert owasp_mapping["category_id"] == category.category_id


def test_fixture_set_spans_every_severity_band():
    from app.services.cvss import severity_from_score

    seen_bands = set()
    for cve in ALL_CVES:
        # Skip v2-only fixtures here: they have no cvssMetricV31 entry at
        # all (that's the point of them - see SYNTHETIC_CVES_V2), and this
        # test is specifically about the v3.1 severity bands the app's own
        # scorer computes, not about v2 severity.
        v31 = cve["metrics"].get("cvssMetricV31")
        if not v31:
            continue
        score = v31[0]["cvssData"]["baseScore"]
        seen_bands.add(severity_from_score(score))
    assert seen_bands == {"Critical", "High", "Medium", "Low"}


def test_v2_only_fixture_has_no_v31_metric():
    """Sanity check on the fixture itself: CVE-2023-90011 must be shaped
    exactly like a real pre-CVSSv3 NVD record (cvssMetricV2 only), or this
    whole regression test class would not actually be exercising the bug
    it claims to."""
    (fixture,) = SYNTHETIC_CVES_V2
    assert "cvssMetricV31" not in fixture["metrics"]
    assert "cvssMetricV30" not in fixture["metrics"]
    assert "cvssMetricV2" in fixture["metrics"]


def test_fixture_set_spans_every_owasp_category():
    from app.services.owasp import map_first_known_cwe

    seen_categories = set()
    for cve in ALL_CVES:
        cwe_ids = [
            d["value"] for w in cve["weaknesses"] for d in w["description"] if d.get("lang") == "en"
        ]
        mapped = map_first_known_cwe(cwe_ids)
        if mapped:
            seen_categories.add(mapped[1].category_id)
    assert seen_categories == {f"A{i:02d}:2021" for i in range(1, 11)}


def test_synthetic_fixtures_are_unambiguously_labeled():
    """Guards against ever silently dropping the disclosure tag from a
    fixture description - these must never be mistakable for a real CVE
    disclosure if they leak into a report, PDF export, or log line."""
    from tests.fixture_cves import SYNTHETIC_CVES

    assert len(SYNTHETIC_CVES) > 0
    for cve in SYNTHETIC_CVES:
        description = cve["descriptions"][0]["value"]
        assert description.startswith("[SYNTHETIC TEST FIXTURE]")
