"""
OWASP Top 10 (2021) mapping service (FR-06).

Maps a CWE identifier to its corresponding OWASP Top 10:2021 risk category.
The mapping table below is curated from the official OWASP Top 10:2021
CWE-to-category mapping data (https://owasp.org/Top10/) and cross-checked
against the CWE examples enumerated in the graduation report's Table 1
("Types of Security Vulnerabilities"), whose specific pairings (e.g.
CWE-1004 -> Insecure Design, CWE-16 -> Security Misconfiguration) are
honored exactly as given in the report.

Per Table 8 ("OWASP Category -> OWASP Mapper + LLM -> Category Analysis")
this module supplies the deterministic mapping half of that pipeline stage;
the AI engine supplies the natural-language "real-world attack examples"
half.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class OwaspCategory:
    category_id: str
    category_name: str


OWASP_TOP_10_2021: dict[str, OwaspCategory] = {
    "A01": OwaspCategory("A01:2021", "Broken Access Control"),
    "A02": OwaspCategory("A02:2021", "Cryptographic Failures"),
    "A03": OwaspCategory("A03:2021", "Injection"),
    "A04": OwaspCategory("A04:2021", "Insecure Design"),
    "A05": OwaspCategory("A05:2021", "Security Misconfiguration"),
    "A06": OwaspCategory("A06:2021", "Vulnerable and Outdated Components"),
    "A07": OwaspCategory("A07:2021", "Identification and Authentication Failures"),
    "A08": OwaspCategory("A08:2021", "Software and Data Integrity Failures"),
    "A09": OwaspCategory("A09:2021", "Security Logging and Monitoring Failures"),
    "A10": OwaspCategory("A10:2021", "Server-Side Request Forgery (SSRF)"),
}

# CWE ID (numeric string, no "CWE-" prefix) -> OWASP Top 10:2021 category key.
CWE_TO_OWASP: dict[str, str] = {
    # --- A01: Broken Access Control ---
    "22": "A01",  # Path Traversal
    "23": "A01",
    "35": "A01",
    "59": "A01",
    "200": "A01",  # Information Exposure
    "201": "A01",
    "219": "A01",
    "264": "A01",
    "275": "A01",
    "276": "A01",
    "284": "A01",  # Improper Access Control
    "285": "A01",  # Improper Authorization
    "352": "A01",  # CSRF
    "425": "A01",
    "441": "A01",
    "497": "A01",
    "538": "A01",
    "540": "A01",
    "548": "A01",
    "552": "A01",
    "566": "A01",
    "601": "A01",  # Open Redirect
    "639": "A01",  # IDOR
    "651": "A01",
    "668": "A01",
    "706": "A01",
    "732": "A01",  # Incorrect Permission Assignment
    "862": "A01",  # Missing Authorization
    "863": "A01",  # Incorrect Authorization
    "913": "A01",
    "922": "A01",
    "1275": "A01",
    # --- A02: Cryptographic Failures ---
    "261": "A02",
    "296": "A02",
    "310": "A02",
    "319": "A02",  # Cleartext Transmission
    "321": "A02",
    "322": "A02",
    "323": "A02",
    "324": "A02",
    "325": "A02",
    "326": "A02",  # Inadequate Encryption Strength
    "327": "A02",  # Broken/Risky Crypto Algorithm
    "328": "A02",  # Weak Hash (e.g. MD5)
    "329": "A02",
    "330": "A02",
    "331": "A02",
    "335": "A02",
    "336": "A02",
    "337": "A02",
    "338": "A02",
    "340": "A02",
    "347": "A02",
    "523": "A02",
    "720": "A02",
    "757": "A02",
    "759": "A02",
    "760": "A02",
    "780": "A02",
    "818": "A02",
    "916": "A02",  # Weak Password Hashing
    # --- A03: Injection ---
    "20": "A03",  # Improper Input Validation
    "74": "A03",
    "75": "A03",
    "77": "A03",  # Command Injection
    "78": "A03",  # OS Command Injection
    "79": "A03",  # Cross-Site Scripting (XSS)
    "80": "A03",
    "83": "A03",
    "87": "A03",
    "88": "A03",
    "89": "A03",  # SQL Injection
    "90": "A03",  # LDAP Injection
    "91": "A03",
    "93": "A03",
    "94": "A03",  # Code Injection
    "95": "A03",
    "96": "A03",
    "97": "A03",
    "98": "A03",
    "99": "A03",
    "113": "A03",
    "116": "A03",
    "138": "A03",
    "184": "A03",
    "470": "A03",
    "471": "A03",
    "564": "A03",  # SQL Injection: Hibernate
    "643": "A03",
    "644": "A03",
    "652": "A03",
    "917": "A03",  # Expression Language Injection
    # --- A04: Insecure Design ---
    "73": "A04",
    "183": "A04",
    "209": "A04",
    "213": "A04",
    "235": "A04",
    "256": "A04",
    "257": "A04",
    "266": "A04",
    "269": "A04",
    "280": "A04",
    "311": "A04",
    "312": "A04",
    "313": "A04",
    "316": "A04",
    "419": "A04",
    "430": "A04",
    "434": "A04",  # Unrestricted File Upload
    "444": "A04",
    "451": "A04",
    "472": "A04",
    "501": "A04",
    "522": "A04",
    "525": "A04",
    "539": "A04",
    "579": "A04",
    "598": "A04",
    "602": "A04",
    "642": "A04",
    "646": "A04",
    "650": "A04",
    "653": "A04",
    "656": "A04",
    "657": "A04",
    "799": "A04",
    "807": "A04",
    "840": "A04",
    "841": "A04",
    "927": "A04",
    "1021": "A04",
    "1173": "A04",
    "1004": "A04",  # Report Table 1: Insecure Design (missing rate limiting)
    # --- A05: Security Misconfiguration ---
    "2": "A05",
    "11": "A05",
    "13": "A05",
    "15": "A05",
    "16": "A05",  # Report Table 1: Security Misconfiguration (default creds)
    "260": "A05",
    "315": "A05",
    "520": "A05",
    "526": "A05",
    "537": "A05",
    "541": "A05",
    "547": "A05",
    "611": "A05",  # XML External Entities (XXE)
    "614": "A05",
    "756": "A05",
    "776": "A05",
    "942": "A05",
    "1032": "A05",
    "1174": "A05",
    # --- A06: Vulnerable and Outdated Components ---
    "937": "A06",
    "1035": "A06",
    "1104": "A06",
    # --- A07: Identification and Authentication Failures ---
    "255": "A07",
    "259": "A07",
    "287": "A07",  # Broken Authentication
    "288": "A07",
    "290": "A07",  # Authentication Bypass by Spoofing
    "294": "A07",
    "295": "A07",
    "297": "A07",
    "300": "A07",
    "302": "A07",
    "304": "A07",
    "306": "A07",  # Missing Authentication for Critical Function
    "307": "A07",  # Improper Restriction of Excessive Auth Attempts
    "346": "A07",
    "384": "A07",  # Session Fixation
    "521": "A07",  # Weak Password Requirements
    "613": "A07",  # Insufficient Session Expiration
    "620": "A07",
    "640": "A07",
    "798": "A07",  # Hard-coded Credentials
    "940": "A07",
    "1216": "A07",
    # --- A08: Software and Data Integrity Failures ---
    "345": "A08",
    "353": "A08",
    "426": "A08",  # Untrusted Search Path
    "494": "A08",
    "502": "A08",  # Deserialization of Untrusted Data
    "565": "A08",
    "784": "A08",
    "829": "A08",
    "830": "A08",
    "915": "A08",
    # --- A09: Security Logging and Monitoring Failures ---
    "117": "A09",
    "223": "A09",
    "532": "A09",
    "778": "A09",
    # --- A10: Server-Side Request Forgery (SSRF) ---
    "918": "A10",
}


def map_cwe_to_owasp(cwe_id: str) -> OwaspCategory | None:
    """cwe_id may be given as 'CWE-89', 'cwe-89', or '89'."""
    normalized = cwe_id.upper().replace("CWE-", "").strip()
    key = CWE_TO_OWASP.get(normalized)
    if key is None:
        return None
    return OWASP_TOP_10_2021[key]


def map_first_known_cwe(cwe_ids: list[str]) -> tuple[str, OwaspCategory] | None:
    """Given a list of CWE ids (as returned by NVD), return the first one
    that has a known OWASP Top 10:2021 mapping, along with that mapping."""
    for cwe in cwe_ids:
        mapping = map_cwe_to_owasp(cwe)
        if mapping is not None:
            return cwe, mapping
    return None
