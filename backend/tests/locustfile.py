"""
Load test (NFR-01 Performance, NFR-04 Scalability): report section 3.16
specifies "Load testing with Locust simulates 100 concurrent users over 10
minutes" against response-time target <=5s at the 95th percentile.

Run against a live instance (requires a real OPENAI_API_KEY/ANTHROPIC_API_KEY
configured on the server, since this hits the real /analyze pipeline):

    locust -f tests/locustfile.py --host http://localhost:8000 \
           --users 100 --spawn-rate 10 --run-time 10m
"""
import random

from locust import HttpUser, between, task

CVE_SAMPLES = ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-1234"]
NL_QUERIES = [
    "SQL injection in a login form",
    "remote code execution via JNDI lookup",
    "cross site scripting in a comment field",
]


class VulnerabilityAssistantUser(HttpUser):
    wait_time = between(1, 3)

    def on_start(self):
        email = f"loadtest_{random.randint(1, 10_000_000)}@example.com"
        response = self.client.post(
            "/api/auth/register",
            json={"email": email, "full_name": "Load Test User", "password": "SuperSecret123"},
        )
        if response.status_code == 201:
            self.token = response.json()["access_token"]
        else:
            login = self.client.post("/api/auth/login", json={"email": email, "password": "SuperSecret123"})
            self.token = login.json().get("access_token", "")

    @property
    def _headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    @task(3)
    def analyze_cve(self):
        self.client.post(
            "/api/vulnerabilities/analyze",
            headers=self._headers,
            json={
                "query": random.choice(CVE_SAMPLES),
                "analysis_depth": "full",
                "include_owasp_mapping": True,
            },
            name="/api/vulnerabilities/analyze [cve]",
        )

    @task(2)
    def search_nl(self):
        self.client.post(
            "/api/vulnerabilities/search",
            headers=self._headers,
            json={"query": random.choice(NL_QUERIES), "limit": 3},
            name="/api/vulnerabilities/search",
        )

    @task(1)
    def view_history(self):
        self.client.get("/api/history?page=1&page_size=10", headers=self._headers)

    @task(1)
    def system_status(self):
        self.client.get("/api/system/status")
