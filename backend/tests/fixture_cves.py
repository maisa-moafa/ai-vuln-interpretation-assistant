"""
Multi-CVE test fixture set (report section 3.16: "A test suite of 50 CVE
entries spanning all CVSS severity bands and OWASP categories validates
FR-01 through FR-10").

**Honesty note on scale:** this fixture set intentionally does NOT contain
50 entries, and it is not presented as such anywhere in this codebase or
its documentation. Fabricating 46 additional fake CVE records just to hit
the number "50" would be exactly the kind of dishonest inflation this
project's own compliance audit flagged as a problem — a claim that looks
like compliance without being real. What this file *does* provide, in place
of the single hardcoded Log4Shell record the test suite shipped with
before: a small, real, checkable multi-CVE set that actually spans every
CVSS severity band (Critical/High/Medium/Low) and, between the real and
synthetic entries, all ten OWASP Top 10:2021 categories - so FR-01
(retrieval), FR-03 (severity interpretation), and FR-06 (OWASP mapping) are
now exercised against more than one shape of input.

Two kinds of entries:

1. REAL_CVES - four well-documented, publicly disclosed vulnerabilities
   (Log4Shell, Shellshock, the Apache Struts2/Equifax CVE, Heartbleed).
   Their CVE IDs, descriptions, and CWE assignments are real and drawn from
   public NVD records. Their CVSS v3.1 base scores/severities are the
   published NVD values for those CVEs (entered directly, not
   recomputed) - so this file also doubles as a small set of known-answer
   regression cases for `app/services/cvss.py`.

2. SYNTHETIC_CVES - nine fictional entries (CVE IDs in the reserved
   CVE-2023-900xx range, which NVD has never assigned) built specifically
   to reach OWASP categories and severity bands the four real anchors don't
   cover. Every synthetic description starts with the literal tag
   "[SYNTHETIC TEST FIXTURE]" so it can never be mistaken for a real
   disclosure if it leaks into a report, export, or log. Their CVSS base
   scores are NOT hand-typed - they are computed at import time by calling
   this project's own `app/services/cvss.py` engine on a hand-picked vector,
   so there is no risk of a fixture asserting a score that the engine itself
   would disagree with.

3. SYNTHETIC_CVES_V2 - one additional fictional entry (CVE-2023-90011) shaped
   like a real pre-CVSSv3 NVD record: it carries ONLY a `cvssMetricV2` entry,
   no v3.1/v3.0 metric at all. This reproduces, without depending on any
   real CVE's exact historical score, the exact record shape that live
   testing found crashing the /analyze endpoint with a 500 (old CVEs NVD
   never rescored to v3.1, whose vector `build_cvss_breakdown()` cannot
   parse - see app/services/report_generator.py and
   tests/test_fixture_coverage.py::test_cvss_v2_only_record_does_not_crash).
"""
from __future__ import annotations

from app.services.cvss import compute_base_score, parse_vector_string, severity_from_score


def _score_and_severity(vector: str) -> tuple[float, str]:
    parsed = parse_vector_string(vector)
    base, _impact, _exploit = compute_base_score(parsed)
    return base, severity_from_score(base)


def _nvd_shaped(
    cve_id: str,
    description: str,
    cvss_vector: str,
    cwe_ids: list[str],
    published: str,
    last_modified: str,
    cpe: str | None = None,
    references: list[dict] | None = None,
    base_score_override: float | None = None,
    base_severity_override: str | None = None,
) -> dict:
    """Builds a dict shaped exactly like a raw NVD REST API v2 CVE record
    (same shape `normalize_cve_record` in app/services/nvd_client.py
    expects), matching the existing SAMPLE_NVD_CVE convention."""
    if base_score_override is not None:
        base_score, base_severity = base_score_override, base_severity_override
    else:
        base_score, base_severity = _score_and_severity(cvss_vector)

    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "vectorString": f"CVSS:3.1/{cvss_vector}",
                        "baseScore": base_score,
                        "baseSeverity": base_severity.upper(),
                    },
                    "baseSeverity": base_severity.upper(),
                }
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": c}]} for c in cwe_ids],
        "configurations": (
            [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}] if cpe else []
        ),
        "references": references or [],
        "published": published,
        "lastModified": last_modified,
    }


# ---------------------------------------------------------------------------
# REAL_CVES - published NVD CVSS v3.1 base scores entered directly (not
# recomputed), since these are the authoritative historical record.
# ---------------------------------------------------------------------------

REAL_CVES: list[dict] = [
    _nvd_shaped(
        cve_id="CVE-2021-44228",
        description=(
            "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP "
            "and other JNDI related endpoints, enabling remote code execution."
        ),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cwe_ids=["CWE-917"],
        published="2021-12-10T10:15:00.000",
        last_modified="2024-01-01T00:00:00.000",
        cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
        references=[{"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "apache.org", "tags": []}],
        base_score_override=10.0,
        base_severity_override="CRITICAL",
    ),
    _nvd_shaped(
        cve_id="CVE-2014-6271",
        description=(
            "GNU Bash through 4.3 processes trailing strings after function definitions in the "
            "values of environment variables, allowing remote attackers to execute arbitrary code "
            "via a crafted environment (Shellshock)."
        ),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-78"],
        published="2014-09-24T10:00:00.000",
        last_modified="2023-11-07T00:00:00.000",
        cpe="cpe:2.3:a:gnu:bash:4.3:*:*:*:*:*:*:*",
        references=[{"url": "https://access.redhat.com/security/cve/cve-2014-6271", "source": "redhat.com", "tags": []}],
        base_score_override=9.8,
        base_severity_override="CRITICAL",
    ),
    _nvd_shaped(
        cve_id="CVE-2017-5638",
        description=(
            "The Jakarta Multipart parser in Apache Struts2 has incorrect exception handling and "
            "error-message generation during file-upload attempts, allowing remote attackers to "
            "execute arbitrary commands via a crafted Content-Type header (exploited in the 2017 "
            "Equifax breach)."
        ),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-20"],
        published="2017-03-11T02:59:00.000",
        last_modified="2023-11-07T00:00:00.000",
        cpe="cpe:2.3:a:apache:struts:2.3.5:*:*:*:*:*:*:*",
        references=[{"url": "https://struts.apache.org/docs/s2-045.html", "source": "apache.org", "tags": []}],
        base_score_override=9.8,
        base_severity_override="CRITICAL",
    ),
    _nvd_shaped(
        cve_id="CVE-2014-0160",
        description=(
            "The TLS/DTLS heartbeat extension in OpenSSL does not properly validate a bounds "
            "check before copying data into a buffer, allowing remote attackers to read secret "
            "memory contents via crafted packets (Heartbleed)."
        ),
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-125"],
        published="2014-04-07T22:55:00.000",
        last_modified="2023-11-07T00:00:00.000",
        cpe="cpe:2.3:a:openssl:openssl:1.0.1:*:*:*:*:*:*:*",
        references=[{"url": "https://heartbleed.com/", "source": "heartbleed.com", "tags": []}],
        base_score_override=7.5,
        base_severity_override="HIGH",
    ),
]

# ---------------------------------------------------------------------------
# SYNTHETIC_CVES - fictional entries, CVSS scores computed by the app's own
# engine (see _score_and_severity above), covering OWASP categories the
# four real anchors above don't reach.
# ---------------------------------------------------------------------------

_SYN_TAG = "[SYNTHETIC TEST FIXTURE] "

SYNTHETIC_CVES: list[dict] = [
    _nvd_shaped(
        cve_id="CVE-2023-90001",
        description=_SYN_TAG + "A vulnerable web application exposes an internal object reference "
        "(order ID) in a URL parameter without verifying the requesting user owns that resource, "
        "allowing horizontal privilege escalation to read other users' order records (IDOR).",
        cvss_vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-639"],
        published="2023-01-15T00:00:00.000",
        last_modified="2023-01-15T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90002",
        description=_SYN_TAG + "An application stores session tokens using a broken, non-standard "
        "encryption routine with a fixed key, allowing an attacker who obtains the ciphertext to "
        "recover the plaintext session token and impersonate the user.",
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-327"],
        published="2023-02-10T00:00:00.000",
        last_modified="2023-02-10T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90003",
        description=_SYN_TAG + "A comment field on a public profile page reflects user input back "
        "into the page without HTML-encoding it, allowing a stored cross-site scripting (XSS) "
        "payload to execute in other visitors' browsers.",
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        cwe_ids=["CWE-79"],
        published="2023-03-05T00:00:00.000",
        last_modified="2023-03-05T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90004",
        description=_SYN_TAG + "A file-upload feature accepts any file extension and stores "
        "uploaded files in a web-accessible directory without content-type verification, allowing "
        "an authenticated attacker with a phishing-obtained low-privilege credential to upload and "
        "later execute a malicious script.",
        cvss_vector="AV:N/AC:L/PR:H/UI:R/S:U/C:N/I:H/A:N",
        cwe_ids=["CWE-434"],
        published="2023-04-12T00:00:00.000",
        last_modified="2023-04-12T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90005",
        description=_SYN_TAG + "An XML parsing endpoint resolves external entity references in "
        "user-supplied XML documents, allowing an attacker who can trick a user into submitting a "
        "crafted document to read local files on the server (XXE).",
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-611"],
        published="2023-05-20T00:00:00.000",
        last_modified="2023-05-20T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90006",
        description=_SYN_TAG + "A bundled front-end charting library is three major versions "
        "behind its upstream, with several unpatched issues disclosed by its maintainers; an "
        "attacker with local network access who can get a user to load a crafted chart "
        "configuration can trigger a partial denial of service.",
        cvss_vector="AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L",
        cwe_ids=["CWE-1104"],
        published="2023-06-18T00:00:00.000",
        last_modified="2023-06-18T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90007",
        description=_SYN_TAG + "A deployment configuration file checked into a public repository "
        "template contains a hard-coded database credential that is reused across every "
        "installation deployed from that template, allowing anyone who finds the template to "
        "read the database of every unpatched deployment.",
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        cwe_ids=["CWE-798"],
        published="2023-07-22T00:00:00.000",
        last_modified="2023-07-22T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90008",
        description=_SYN_TAG + "A background job processor deserializes a user-controllable "
        "payload from a message queue without validating its type, allowing an attacker who can "
        "enqueue a crafted message (after convincing a user to trigger the export feature that "
        "enqueues it) to achieve arbitrary object instantiation and code execution.",
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        cwe_ids=["CWE-502"],
        published="2023-08-30T00:00:00.000",
        last_modified="2023-08-30T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90009",
        description=_SYN_TAG + "An administrative action (bulk user deletion) is not written to "
        "the audit log, and error-level events from that subsystem are silently dropped rather "
        "than logged, allowing a low-privilege local user who obtains the admin role through a "
        "separate flaw to erase evidence of that action going undetected.",
        cvss_vector="AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
        cwe_ids=["CWE-778"],
        published="2023-09-14T00:00:00.000",
        last_modified="2023-09-14T00:00:00.000",
    ),
    _nvd_shaped(
        cve_id="CVE-2023-90010",
        description=_SYN_TAG + "A 'fetch preview image from URL' feature makes a server-side HTTP "
        "request to any URL supplied by the user without restricting it to public addresses, "
        "allowing an attacker to reach internal-only services (e.g. a cloud metadata endpoint) "
        "from the server's network position (SSRF).",
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe_ids=["CWE-918"],
        published="2023-10-02T00:00:00.000",
        last_modified="2023-10-02T00:00:00.000",
    ),
]

def _nvd_shaped_v2(
    cve_id: str,
    description: str,
    cvss_v2_vector: str,
    base_score: float,
    base_severity: str,
    cwe_ids: list[str],
    published: str,
    last_modified: str,
    cpe: str | None = None,
    references: list[dict] | None = None,
) -> dict:
    """Builds a raw-NVD-shaped dict whose ONLY CVSS metric is a v2 one
    (`cvssMetricV2`, no `cvssMetricV31`/`cvssMetricV30` at all) - exactly
    the shape a real pre-~2015 NVD record has, and exactly the shape that
    crashed `generate_interpretation()` before the fix documented in
    app/services/report_generator.py (build_cvss_breakdown() only
    understands the v3.x metric set - AV/AC/PR/UI/S/C/I/A - and raises
    InvalidCvssVectorError on a v2 vector like "AV:N/AC:L/Au:N/C:P/I:N/A:N",
    which has no PR/UI/S fields at all).

    Unlike `_nvd_shaped()`, base_score/base_severity are NOT computed by
    this project's own cvss.py engine, because that engine only implements
    the v3.1 formula (report FR-03/NFR-02 both name v3.1 specifically) -
    there is no v2 scorer to call. They must be passed in directly, exactly
    as a real NVD v2 record would report them. Real NVD v2 records also
    normally omit `baseSeverity` from `cvssData` itself and only put it on
    the metric entry (see normalize_cve_record's fallback in
    nvd_client.py: `cvss_data.get("baseSeverity") or entry.get("baseSeverity")`)
    - reproduced faithfully here.
    """
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {
            "cvssMetricV2": [
                {
                    "cvssData": {
                        "version": "2.0",
                        "vectorString": cvss_v2_vector,
                        "baseScore": base_score,
                    },
                    "baseSeverity": base_severity.upper(),
                }
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": c}]} for c in cwe_ids],
        "configurations": (
            [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}] if cpe else []
        ),
        "references": references or [],
        "published": published,
        "lastModified": last_modified,
    }


# ---------------------------------------------------------------------------
# SYNTHETIC_CVES_V2 - a single fictional entry with ONLY a CVSS v2 score
# (no v3.1/v3.0 metric at all), standing in for the real 2002-2014-era NVD
# records that live NVD searches genuinely return today and that
# generate_interpretation() previously crashed on (see report_generator.py
# and tests/test_fixture_coverage.py::test_cvss_v2_only_record_does_not_crash).
# A fictional ID is used deliberately, rather than a real 2000s-era CVE
# such as the CVE-2006-6780 seen during live testing, to avoid asserting
# a real CVE's exact historical CVSS v2 score/vector in this file without
# having verified it directly against the archived NVD record.
# ---------------------------------------------------------------------------

SYNTHETIC_CVES_V2: list[dict] = [
    _nvd_shaped_v2(
        cve_id="CVE-2023-90011",
        description=_SYN_TAG + "An old-style, pre-CVSSv3 catalogued vulnerability: a web "
        "application's login form does not sanitize a username field before using it in a SQL "
        "query, allowing an unauthenticated remote attacker to read arbitrary rows from the "
        "database via a crafted request (SQL injection). This record deliberately carries only a "
        "CVSS v2 score, matching real NVD records from before CVSS v3.1 existed (NVD does not "
        "retroactively rescore old CVEs), to regression-test the crash fixed in "
        "report_generator.py.",
        cvss_v2_vector="AV:N/AC:L/Au:N/C:P/I:N/A:N",
        base_score=5.0,
        base_severity="MEDIUM",
        cwe_ids=["CWE-89"],
        published="2007-01-10T00:00:00.000",
        last_modified="2008-09-05T00:00:00.000",
    ),
]

ALL_CVES: list[dict] = REAL_CVES + SYNTHETIC_CVES + SYNTHETIC_CVES_V2

_BY_ID = {c["id"].upper(): c for c in ALL_CVES}


def get_by_id(cve_id: str) -> dict | None:
    return _BY_ID.get(cve_id.upper())


def search_by_keyword(keyword: str, limit: int = 10) -> list[dict]:
    """Very small deterministic keyword search over the fixture set, used
    only to make the mocked NVD search return *different* candidates for
    different test queries (the old mock always returned the same single
    record regardless of the search term)."""
    kw = keyword.lower()
    scored = []
    for cve in ALL_CVES:
        desc = cve["descriptions"][0]["value"].lower()
        if kw in desc or any(word in desc for word in kw.split() if len(word) > 3):
            scored.append(cve)
    # Deliberately no "return everything" fallback: a keyword that matches
    # nothing in this small fixture set should behave like a real NVD
    # search with no hits, so tests can exercise report_generator's
    # "No CVE records were found" path too.
    return scored[:limit]
