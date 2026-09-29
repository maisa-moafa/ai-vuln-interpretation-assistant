"""Unit tests for the deterministic NL-query similarity ranking (FR-02)."""
from app.services.matching import rank_candidates, similarity_score


def test_similarity_is_higher_for_closer_description():
    query = "remote code execution in log4j via JNDI lookup"
    close = "Apache Log4j2 JNDI features allow remote code execution via LDAP lookups"
    far = "Buffer overflow in an embedded printer driver causing local crash"
    assert similarity_score(query, close) > similarity_score(query, far)


def test_rank_candidates_orders_by_confidence_desc():
    query = "sql injection in login form"
    candidates = [
        {"cve_id": "CVE-A", "description": "Unrelated buffer overflow issue in a media codec"},
        {"cve_id": "CVE-B", "description": "SQL injection vulnerability in the login form authentication"},
    ]
    ranked = rank_candidates(query, candidates, limit=2)
    assert ranked[0]["cve_id"] == "CVE-B"
    assert ranked[0]["confidence"] >= ranked[1]["confidence"]


def test_rank_candidates_respects_limit():
    query = "test"
    candidates = [{"cve_id": f"CVE-{i}", "description": "some description text"} for i in range(10)]
    ranked = rank_candidates(query, candidates, limit=3)
    assert len(ranked) == 3
