"""Unit tests for OWASP Top 10:2021 mapping (FR-06)."""
from app.services.owasp import map_cwe_to_owasp, map_first_known_cwe


def test_sql_injection_maps_to_injection_category():
    mapping = map_cwe_to_owasp("CWE-89")
    assert mapping is not None
    assert mapping.category_id == "A03:2021"
    assert mapping.category_name == "Injection"


def test_broken_authentication_maps_to_auth_failures():
    mapping = map_cwe_to_owasp("CWE-287")
    assert mapping.category_id == "A07:2021"


def test_ssrf_maps_to_a10():
    mapping = map_cwe_to_owasp("918")
    assert mapping.category_id == "A10:2021"


def test_report_table1_pairing_insecure_design():
    """The report's own Table 1 pairs CWE-1004 with 'Insecure Design'."""
    mapping = map_cwe_to_owasp("CWE-1004")
    assert mapping.category_name == "Insecure Design"


def test_unknown_cwe_returns_none():
    assert map_cwe_to_owasp("CWE-999999") is None


def test_map_first_known_cwe_skips_unmapped_entries():
    result = map_first_known_cwe(["CWE-999999", "CWE-79"])
    assert result is not None
    cwe_id, category = result
    assert cwe_id == "CWE-79"
    assert category.category_id == "A03:2021"
