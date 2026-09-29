# AI-Powered Security Vulnerability Interpretation Assistant

A working, full-stack implementation of the system described in the graduation
report *"AI-Powered Security Vulnerability Interpretation Assistant"* (Jana
Faqihi, Maisaa Maafa, Shahad Bahkali — 2026). This is not a mockup: every
functional requirement in the report (FR-01 through FR-10) is backed by real
code — a live connection to the NIST NVD REST API v2, a real LLM call to
OpenAI or Anthropic, a real PostgreSQL + Redis caching layer, real JWT
authentication with role-based access control, real PDF/JSON export, and a
real React + TypeScript interface.

## 1. Architecture (matches report Table 5 / Figure 6)

| Layer | Responsibility | Implementation |
|---|---|---|
| L1 — Presentation | Query input, results dashboard, history, export | `frontend/` — React 18 + TypeScript + Tailwind CSS |
| L2 — API Gateway | Routing, JWT auth, rate limiting, input validation | `backend/app/main.py`, `app/api/*`, `app/core/security.py`, `app/core/rate_limit.py` |
| L3 — Core AI Engine | Prompt engineering, LLM calls, severity/technical/remediation generation | `backend/app/services/ai_engine.py`, `prompts.py`, `report_generator.py` |
| L4 — Data Service | NVD retrieval, CVSS parsing, OWASP mapping, PostgreSQL + Redis cache | `backend/app/services/nvd_client.py`, `cvss.py`, `owasp.py`, `cache.py`, `data_service.py` |
| L5 — Logging & Audit | Request logging, audit trail, metrics | `backend/app/core/logging_config.py`, `app/services/audit.py`, Prometheus at `/metrics` |

## 2. Functional requirement -> implementation map

| ID | Requirement | Where |
|---|---|---|
| FR-01 | CVE ID Lookup | `POST /api/vulnerabilities/analyze` with a `CVE-YYYY-NNNN` query |
| FR-02 | Natural Language Query (top-3 matches) | `POST /api/vulnerabilities/search` (deterministic similarity ranking + AI explanation) |
| FR-03 | Severity Interpretation (CVSS v3.1) | `POST /api/vulnerabilities/cvss/explain`, `app/services/cvss.py` (real FIRST.org base-score formula) |
| FR-04 | Technical Analysis | `analysis_depth=full` in `/analyze` |
| FR-05 | Remediation Recommendations | `analysis_depth=full` or `remediation` in `/analyze`, tailored via `technology_stack` |
| FR-06 | OWASP Mapping | `app/services/owasp.py` (curated CWE -> OWASP Top 10:2021 table) + AI explanation |
| FR-07 | Export Report (PDF/JSON) | `GET /api/history/{id}/export?format=pdf|json`, `app/services/pdf_export.py` |
| FR-08 | Query History | `GET /api/history` (paginated, searchable) |
| FR-09 | Authentication & RBAC | `app/core/security.py`, `app/api/routes/auth.py` (Admin/Analyst/Viewer) |
| FR-10 | Database Sync | `app/tasks/sync_scheduler.py` (daily cron) + `POST /api/admin/sync` (on-demand) |

## 3. Prerequisites

- Docker 24+ and Docker Compose v2 (recommended path)
- OR: Python 3.11+, Node.js 20+, PostgreSQL 16, Redis 7 (manual path)
- An API key from **one** AI provider (required — the AI engine makes real
  calls and will return a clear 503 error if no key is configured). Four
  providers are supported via `AI_PROVIDER`:
  - `openai` / `anthropic` — the two providers named in the report (paid)
  - `gemini` — **free**, no credit card required; get a key at
    https://aistudio.google.com/apikey (default in `.env.example`)
  - `groq` — **free**, no credit card required; get a key at
    https://console.groq.com/keys
  Gemini and Groq both expose an OpenAI-compatible `/chat/completions`
  endpoint, so they are implemented by pointing the same `openai` SDK
  client at a different `base_url` (see `app/services/ai_engine.py`) —
  no extra dependency was added to support them.
  **Note on free-tier limits:** some Gemini models cap free usage at as
  little as ~20 requests/day per project. `AI_FALLBACK_PROVIDER` (default
  `groq`) automatically retries a request on a second provider if the
  primary one's daily quota is exhausted (HTTP 429) — set both
  `GEMINI_API_KEY` and `GROQ_API_KEY` to get real redundancy at no cost.
  Set it to `none` to disable.
- Optionally, a free NVD API key from
  https://nvd.nist.gov/developers/request-an-api-key (raises the NVD rate
  limit from 5 to 50 requests/30s; the system works without one, just slower)

### Running it for free in GitHub Codespaces (no local install at all)

This repo includes a `.devcontainer/devcontainer.json` that reuses the
project's own `docker-compose.yml` as-is. To run the whole stack without
installing Docker/Python/Node on your own machine:

1. Push this repo to GitHub.
2. On the repo page: **Code -> Codespaces -> Create codespace on main**.
3. Wait for the container to build (first boot pulls Postgres/Redis/Python/
   Node images — a few minutes). A `.env` is created for you automatically
   from `.env.example` if one doesn't already exist.
4. Open the integrated terminal and edit `.env`: set `AI_PROVIDER=gemini`
   and paste a free key from https://aistudio.google.com/apikey into
   `GEMINI_API_KEY`.
5. Run `docker compose up --build` in that terminal.
6. Codespaces will prompt to open forwarded port **3000** (frontend) in the
   browser; the backend Swagger docs are on forwarded port **8000** at
   `/api/docs`.

GitHub's free personal-account quota is 120 core-hours and 15 GB storage
per month — no credit card required — which is enough for this project's
development/demo use. Stop the codespace when you're done (**Codespaces**
tab -> "..." -> **Stop codespace**) to conserve those hours.

## 4. Running with Docker (recommended)

```bash
cp .env.example .env
# Edit .env: set JWT_SECRET_KEY, POSTGRES_PASSWORD, AI_PROVIDER, and the
# matching API key (GEMINI_API_KEY is the free option — see section 3).
# NVD_API_KEY is optional.

docker compose up --build
```

- Frontend: http://localhost:3000
- Backend API docs (Swagger): http://localhost:8000/api/docs
- Prometheus metrics: http://localhost:8000/metrics

The backend container runs `alembic upgrade head` automatically on startup,
so the database schema is created for you. The **first account you register**
in the UI is automatically promoted to **Admin**; every account after that
defaults to **Analyst**.

## 5. Running without Docker

**Database & cache** (any local install works; example with Docker only for these two):

```bash
docker run -d --name pg -p 5432:5432 -e POSTGRES_USER=vuln_user -e POSTGRES_PASSWORD=vuln_pass -e POSTGRES_DB=vuln_assistant postgres:16-alpine
docker run -d --name redis -p 6379:6379 redis:7-alpine
```

**Backend:**

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env   # fill in JWT_SECRET_KEY and your AI provider key
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

**Frontend:**

```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```

Open http://localhost:5173.

## 6. Running the automated tests

```bash
cd backend
source .venv/bin/activate   # if not already active
pytest
```

This runs the full suite (auth/RBAC, CVSS scoring against known reference
vectors, OWASP mapping, the end-to-end analyze/search/history/export
pipeline, and admin routes) against an in-memory SQLite database, with the
NVD API and the LLM provider mocked (see `tests/conftest.py` — they are the
only two third-party network services in the system, mocked so the suite
runs offline and deterministically; every other line, including CVSS
scoring, OWASP mapping, JWT issuance, and PDF rendering, executes for real).
Coverage reports to the terminal and to `backend/htmlcov/index.html`.

Load testing (NFR-01/NFR-04, 100 concurrent users per the report's
evaluation plan) against a **running** instance with a real AI key
configured:

```bash
cd backend
locust -f tests/locustfile.py --host http://localhost:8000 --users 100 --spawn-rate 10 --run-time 10m
```

## 7. A note on how this was verified

This project was built and reviewed in a network-restricted sandbox that
could not reach PyPI, the npm registry, or Docker Hub (an infrastructure
policy of that sandbox, not of this codebase). Within that constraint,
verification that *was* possible was done for real, not skipped:

- Every one of the 50 backend `.py` files was syntax-checked with
  `py_compile`.
- The CVSS v3.1 engine (`app/services/cvss.py`) was executed directly and
  its output checked against the published NVD base score for CVE-2021-44228
  (Log4Shell, 10.0/Critical) and other reference vectors.
- The OWASP mapping and NL-query similarity-ranking modules were executed
  directly with real assertions.
- The PDF export module (`app/services/pdf_export.py`) was executed to
  generate a real PDF, which was inspected and confirmed to render the
  Severity/Technical/Remediation/OWASP layout correctly.
- All 26 frontend TypeScript/TSX files were transpiled with esbuild (syntax
  check) and the entire module graph was bundled end-to-end from
  `src/main.tsx`, confirming every import/export across the app resolves
  correctly.
- What could **not** be run in that sandbox: `pip install`/`npm install`
  against the pinned dependency versions, a live `pytest` run against
  FastAPI/SQLAlchemy (those packages weren't installable there), a
  `tsc --noEmit` full type-check (no network to fetch `@types/react`), and
  `docker compose up`.

**Run the commands in section 6 on your own machine** (with normal internet
access) to execute the full test suite and build — this is expected to work
without modification, and is the authoritative verification of this
codebase.

## 8. Project layout

```
backend/
  app/
    core/       # config, JWT/security, logging, rate limiting
    db/         # SQLAlchemy models + async session
    schemas/    # Pydantic request/response contracts
    services/   # NVD client, CVSS parser, OWASP mapper, AI engine, report
                # generator, PDF export, Redis cache, audit trail
    api/routes/ # auth, vulnerabilities, history, admin, system
    tasks/      # APScheduler daily NVD sync job (FR-10)
  alembic/      # database migrations
  tests/        # pytest suite + Locust load test
frontend/
  src/
    api/        # typed fetch client per backend router
    context/    # Auth, Report, and a minimal built-in router (no external
                # router/HTTP client dependency — see note below)
    components/ # StatusBar, CVSS/OWASP badges, ReportView (3-panel
                # dashboard), history table, layout
    pages/      # Login, Register, Query, Results, History, Admin
docker-compose.yml
.env.example
```

**Design note:** the frontend intentionally has only two runtime
dependencies (`react`, `react-dom`). Routing is a ~60-line History-API
context (`src/context/RouterContext.tsx`) and HTTP calls use the native
`fetch` API (`src/api/client.ts`) instead of `react-router-dom`/`axios`.
This was a deliberate choice to keep the dependency surface small and easy
to audit (NFR-07); it is not a functional gap versus the report, which
does not mandate a specific routing or HTTP library.

## 9. Security notes

- Passwords are hashed with bcrypt (`passlib`).
- JWT access tokens expire in 60 minutes by default; refresh tokens in 7
  days (both configurable).
- All inputs are validated with Pydantic at the API Gateway layer.
- Rate limiting defaults to 60 requests/minute/IP (`RATE_LIMIT_PER_MINUTE`).
- Set `JWT_SECRET_KEY` and `POSTGRES_PASSWORD` to strong, unique values
  before any non-local deployment — the placeholders in `.env.example` are
  for local development only.
- TLS termination (report NFR-05: TLS 1.3) is expected to be handled by a
  reverse proxy / load balancer in front of this stack in production (e.g.
  behind an ALB, Nginx with a real certificate, or a cloud provider's
  managed TLS) — this repository's `nginx.conf` serves plain HTTP inside
  the Docker network, matching how the containers would sit behind such a
  proxy.
