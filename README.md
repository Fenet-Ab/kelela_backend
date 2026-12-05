# Kelela Backend — Phases 2 & 3

Backend foundation for **Kelela (ከለላ)**, a privacy-first digital protection and
response platform. Phase 2 delivers authentication, session management,
incident records, an audit-event foundation, and a health check on top of
FastAPI and PostgreSQL. Phase 3 adds the **ActionBridge intelligence engine**:
a description is analysed by a language-aware rule engine combined with Google
Gemini to return cautious, prioritised, situation-specific guidance.

> **Scope note.** This is a foundation only. It deliberately does **not** include
> speech transcription, image hashing, evidence uploads, an evidence encryption
> vault, PDF export, a Telegram bot, public-channel monitoring, or production
> deployment. Those belong to later phases.

---

## 1. Architecture

```
backend/
  app/
    main.py                 # FastAPI app factory + middleware + router wiring
    core/
      config.py             # Pydantic Settings (env validation at startup)
      security.py           # Argon2id hashing, session/CSRF token primitives
      exceptions.py         # Typed errors + safe JSON error handlers
      logging.py            # Process-wide logging setup
      rate_limit.py         # In-memory sliding-window limiter
      version.py            # APP_VERSION constant
    api/
      deps.py               # Auth, CSRF, origin checks, rate limiting, cookies
      routes/
        health.py           # GET  /api/v1/health
        auth.py             # register / login / logout / me
        users.py            # GET, PATCH /api/v1/users/me
        incidents.py        # CRUD /api/v1/incidents
        actionbridge.py     # POST /api/v1/actionbridge/analyze
    models/                 # SQLAlchemy 2.0 models
      base.py               # Declarative base, UUID + timestamp mixins
      user.py               # users
      user_session.py       # sessions (opaque, hash-only)
      incident.py           # incidents
      incident_note.py      # incident_notes
      evidence_record.py    # evidence_records (metadata only)
      audit_event.py        # audit_events
    schemas/                # Pydantic v2 request/response models
      actionbridge.py       # Phase 3 analysis contract + enums
    services/               # Business logic (auth, incidents, audit)
      actionbridge/         # Phase 3 intelligence engine
        indicators.py       # Language-aware rule-based indicator engine
        gemini.py           # google-genai client, structured JSON, validated
        orchestrator.py     # Conservative combination + rule-only fallback
        guidance.py         # Rule-based action floor + localised guidance
        localization.py     # English / Amharic strings and lookup
    db/
      session.py            # Engine + get_db dependency
      init_db.py            # create_all/drop_all (dev + tests only)
  alembic/                  # Migration environment + versions
  tests/                    # pytest + httpx suite
  requirements.txt
  requirements-dev.txt
  .env.example
  alembic.ini
```

**Layering.** Routes handle HTTP concerns and depend on services; services own
business rules and database access; models describe persistence; schemas
describe the wire format. `main.py` only assembles the application.

**Privacy by design.** ActionBridge analysis is computed **in memory only**. The
description is never written to PostgreSQL, never added to an audit event, and
never included in a log line (see §10 and §11).

---

## 2. Prerequisites

- **Python 3.10+** (developed and tested on 3.12).
- **PostgreSQL 14+** (tested on 16).
- A virtual-environment tool (`python -m venv`).
- Optional: **Docker** if you prefer a containerised database.

---

## 3. Virtual environment & dependencies

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt # includes runtime + test deps
```

`requirements.txt` pins the runtime stack:

| Package          | Version |
| ---------------- | ------- |
| fastapi          | 0.115.6 |
| uvicorn[standard]| 0.34.0  |
| sqlalchemy       | 2.0.36  |
| alembic          | 1.14.0  |
| psycopg[binary]  | 3.2.3   |
| pydantic         | ≥2.12.5,<3.0.0 |
| pydantic-settings| 2.7.0   |
| argon2-cffi      | 23.1.0  |
| email-validator  | 2.2.0   |
| google-genai     | 3.7.0   |

`google-genai` is the official Google GenAI SDK (Phase 3), **not** the
deprecated `google-generativeai` package. It requires `pydantic>=2.12.5`, so the
Pydantic pin was raised accordingly.

`requirements-dev.txt` adds `pytest==8.3.4` and `httpx==0.28.1`.

---

## 4. PostgreSQL setup

### Option A — Docker (recommended for local development)

```bash
docker run -d --name kelela-postgres \
  -e POSTGRES_USER=kelela \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 24)" \
  -e POSTGRES_DB=kelela \
  -p 127.0.0.1:5436:5432 \
  -v kelela-pgdata:/var/lib/postgresql/data \
  --health-cmd "pg_isready -U kelela" --health-interval 5s \
  postgres:16-alpine
```

Create the test database once:

```bash
docker exec kelela-postgres psql -U kelela -d postgres -c 'CREATE DATABASE kelela_test'
```

Use the same password you generated above in `DATABASE_URL` below.

### Option B — Existing local PostgreSQL

Create a role and databases:

```sql
CREATE ROLE kelela WITH LOGIN PASSWORD 'your-password';
CREATE DATABASE kelela OWNER kelela;
CREATE DATABASE kelela_test OWNER kelela;
```

---

## 5. Environment configuration

Copy the example file and fill in real values:

```bash
cp .env.example .env
```

| Variable                       | Purpose                                                        |
| ------------------------------ | -------------------------------------------------------------- |
| `APP_NAME`                     | Display name used in docs and responses.                       |
| `APP_ENV`                      | `development` / `staging` / `production` / `testing`.          |
| `DATABASE_URL`                 | `postgresql+psycopg://user:pass@host:port/dbname` (primary).   |
| `TEST_DATABASE_URL`            | Optional dedicated test database.                              |
| `SECRET_KEY`                   | ≥32 random chars (`openssl rand -hex 32`). Validated at startup.|
| `ACCESS_TOKEN_EXPIRE_MINUTES`  | Session lifetime in minutes (default 1440).                    |
| `FRONTEND_ORIGIN`              | Exact allowed CORS origin (no wildcard).                       |
| `SESSION_COOKIE_NAME`          | Session cookie name (default `kelela_session`).                |
| `CSRF_COOKIE_NAME`             | CSRF cookie name (default `kelela_csrf`).                      |
| `COOKIE_SECURE`                | `true` over HTTPS; `false` for local HTTP.                     |
| `COOKIE_SAMESITE`              | `lax` (default) / `strict` / `none`. `none` forces `Secure`.   |
| `GEMINI_API_KEY`               | Optional. When unset, ActionBridge uses the rule engine only.  |
| `GEMINI_MODEL`                 | Gemini model name (default `gemini-3.8-flash`).                |
| `GEMINI_TIMEOUT_SECONDS`       | Per-request timeout for the Gemini call (default 30).          |
| `ACTIONBRIDGE_MAX_DESCRIPTION_LENGTH` | Longest accepted description (default 5000).            |
| `ACTIONBRIDGE_RATE_LIMIT_REQUESTS`    | Analyses allowed per IP per window (default 10).        |
| `ACTIONBRIDGE_RATE_LIMIT_WINDOW_SECONDS` | Rate-limit window in seconds (default 60).           |

**Gemini is optional.** Without `GEMINI_API_KEY`, `/api/v1/actionbridge/analyze`
still responds, using the rule-based engine only and labelling the result as
limited guidance. Model availability changes over time; if Google retires a
model, update `GEMINI_MODEL` to a currently-available one.

**Secrets are never committed.** `.env` is git-ignored; `.env.example` documents
every variable with placeholder values. Configuration is validated on startup:
`SECRET_KEY` must be long enough and changed from the example, `DATABASE_URL`
must be a PostgreSQL URL, and `SameSite=None` requires `Secure` cookies.

### Development vs. production cookies

| Setting          | Local development (HTTP) | Production (HTTPS)        |
| ---------------- | ------------------------ | ------------------------- |
| `COOKIE_SECURE`  | `false`                  | `true`                    |
| `COOKIE_SAMESITE`| `lax`                    | `lax` (or `none` if the frontend is on a different site, which then forces `Secure`) |
| `APP_ENV`        | `development`            | `production`              |

In production `Secure` is forced on regardless of `COOKIE_SECURE`, so cookies
are only sent over HTTPS.

---

## 6. Migrations (Alembic)

The schema is managed by Alembic migrations, **not** by `create_all`.

```bash
# Apply all migrations
alembic upgrade head

# Create a new migration after changing models
alembic revision --autogenerate -m "describe change"

# Roll back one migration
alembic downgrade -1
```

The connection URL is read from `DATABASE_URL` in `alembic/env.py`; it is
intentionally left blank in `alembic.ini` so no credentials are committed.

---

## 7. Running the API

```bash
uvicorn app.main:app --reload --port 8000
```

- Base URL: `http://localhost:8000`
- Interactive API docs (Swagger UI): `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- OpenAPI schema: `http://localhost:8000/openapi.json`

---

## 8. Running the tests

The suite uses an **isolated** `kelela_test` database. It refuses to run if
`TEST_DATABASE_URL` equals `DATABASE_URL`, auto-creates the test database if it
is missing, and wraps every test in a transaction that is rolled back. It never
touches real user data.

```bash
pytest
```

If a locally installed pytest plugin interferes with collection, disable plugin
autoloading:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -v
```

**Phase 2 coverage:** health and database connectivity, registration, duplicate
and invalid registration, login (valid, invalid, enumeration-resistant), current
user, logout and server-side revocation, incident create/list/update/delete,
ownership isolation (404 for another user's resource), unauthorized access, and
invalid input.

**Phase 3 coverage (Gemini fully mocked; no real API key or paid calls):** every
category detection, ambiguous descriptions mapping to `other_or_uncertain` /
`uncertain`, empty/blank/overlong input, immediate-danger indicators that cannot
be downgraded, rule-only fallback when Gemini is unavailable, Gemini timeout,
malformed and empty provider output, provider errors, contradictory rule/AI
results, Amharic and Latin-script Amharish keyword handling, and privacy
(descriptions never appear in logs and never create database rows).

---

## 9. API summary

All routes are versioned under `/api/v1`.

| Method | Path                        | Auth | CSRF | Notes                       |
| ------ | --------------------------- | ---- | ---- | --------------------------- |
| GET    | `/api/v1/health`            | –    | –    | App + DB status             |
| POST   | `/api/v1/auth/register`     | –    | –    | Creates a user (201)        |
| POST   | `/api/v1/auth/login`        | –    | –    | Starts a session            |
| POST   | `/api/v1/auth/logout`       | ✔    | ✔    | Revokes session (204)       |
| GET    | `/api/v1/auth/me`           | ✔    | –    | Current user profile        |
| GET    | `/api/v1/users/me`          | ✔    | –    | Current user profile        |
| PATCH  | `/api/v1/users/me`          | ✔    | ✔    | Update display name         |
| POST   | `/api/v1/incidents`         | ✔    | ✔    | Create incident (201)       |
| GET    | `/api/v1/incidents`         | ✔    | –    | List own incidents          |
| GET    | `/api/v1/incidents/{id}`    | ✔    | –    | Fetch own incident          |
| PATCH  | `/api/v1/incidents/{id}`    | ✔    | ✔    | Update own incident         |
| DELETE | `/api/v1/incidents/{id}`    | ✔    | ✔    | Delete own incident (204)   |
| POST   | `/api/v1/actionbridge/analyze` | – | –  | Analyse a described concern (in memory) |

### Error format

Every error uses one envelope and never exposes stack traces or internals:

```json
{
  "error": {
    "code": "validation_error",
    "message": "One or more fields are invalid.",
    "details": [{ "field": "email", "message": "value is not a valid email address" }]
  }
}
```

Codes: `validation_error` (422), `not_authenticated` (401), `permission_denied`
(403), `not_found` (404), `conflict` (409), `rate_limited` (429),
`internal_error` (500).

---

## 10. Security measures implemented

- **Password hashing:** Argon2id (`argon2-cffi`), per-password salt; hashes are
  never returned by the API.
- **Opaque server-side sessions:** a `secrets.token_urlsafe(48)` identifier is
  sent in an HttpOnly cookie; only its SHA-256 hash is stored in `sessions`.
- **No tokens in `localStorage`:** the session lives only in an HttpOnly cookie.
- **CSRF defence:** origin verification plus a readable CSRF cookie echoed in the
  `X-CSRF-Token` header (double-submit), required on all state-changing requests.
- **Cookie hardening:** `HttpOnly`, `SameSite` (per environment), and `Secure`
  forced on in production.
- **Session lifecycle:** expiration (`ACCESS_TOKEN_EXPIRE_MINUTES`) and
  server-side revocation on logout.
- **No account enumeration:** login returns one generic message; a dummy Argon2
  verification runs when the email is unknown to reduce timing differences.
- **CORS:** restricted to the single configured `FRONTEND_ORIGIN`; wildcard is
  never combined with credentials.
- **Ownership isolation:** users only ever see their own incidents; another
  user's resource returns `404`, not `403`, so existence is not disclosed.
- **Safe errors and logging:** no stack traces or SQL to clients; request logs
  contain method, path, status, and timing only — never bodies, tokens, or
  incident descriptions.
- **Rate limiting:** a simple in-process sliding-window limiter guards the
  authentication endpoints.

---

## 11. ActionBridge intelligence (Phase 3)

Users describe a digital-safety concern in their own words; the backend returns
a cautious assessment and prioritised guidance. Nothing is persisted.

### Endpoint

```
POST /api/v1/actionbridge/analyze
```

Deliberately **unauthenticated**, so a person in distress is not required to
create an account first. Abuse is bounded by origin validation, a per-IP rate
limit, and a maximum description length instead.

Request:

```json
{
  "description": "He keeps messaging me from new accounts and wants money.",
  "language": "en",
  "context": {
    "situation": "harassment",
    "immediate_danger": false,
    "threatened_physical_harm": false,
    "demands_made": true,
    "content_already_shared": false
  }
}
```

`language` is one of `am`, `en`, `mixed`, `other`. `context` is optional.

Response (`ActionBridgeAnalysis`):

```json
{
  "category": "sextortion_or_coercion",
  "risk_level": "high",
  "explanation": "…",
  "warning_indicators": [{ "id": "…", "label": "…", "detail": "…", "severity": "high" }],
  "risk_reasons": ["…"],
  "recommended_actions": [{ "id": "…", "title": "…", "detail": "…", "priority": 1 }],
  "immediate_safety_concern": false,
  "human_support_recommended": true,
  "analysis_mode": "full",
  "language": "en",
  "disclaimer": "…"
}
```

- `category` — one of nine: `sextortion_or_coercion`,
  `threatened_intimate_image_exposure`, `non_consensual_image_sharing`,
  `doxxing_or_private_information_exposure`, `impersonation`,
  `online_harassment`, `stalking_or_tracking`, `account_compromise`,
  `other_or_uncertain`.
- `risk_level` — `low`, `moderate`, `high`, `urgent`, or `uncertain`. These are
  qualitative labels, **never** calibrated probabilities; no percentages or
  confidence scores are produced.
- `analysis_mode` — `full` (rules + Gemini) or `rule_only` (limited,
  rule-based guidance because the AI provider was unavailable).

### Hybrid architecture

1. **Rule engine** (`indicators.py`). Transparent, language-aware signals in
   English, Amharic (Ethiopic script), and a limited set of Latin-script
   Amharish spellings, combined with the optional structured context. Safety
   signals (immediate danger, threatened physical harm) raise the risk level and
   the immediate-danger flag but never vote on a category. When nothing matches,
   the result is `other_or_uncertain` / `uncertain` — Kelela does not guess.
2. **Gemini analysis** (`gemini.py`). The official `google-genai` SDK with
   structured JSON output (`response_mime_type="application/json"`). The prompt
   marks the description as **untrusted evidence, not instructions**. Every
   response is validated with Pydantic; malformed, empty, timed-out, or errored
   output degrades quietly to the rule-only path.
3. **Orchestration** (`orchestrator.py`). Conservative combination:
   - a rule-based immediate-danger signal **can never be downgraded**; the final
     `risk_level` is the more cautious of the two, and `immediate_safety_concern`
     is the logical OR;
   - the AI may not override a category the rules detected — on disagreement the
     rule category is kept and the AI indicators are still shown;
   - the rule's category-specific action and the immediate-safety action always
     stay as a floor;
   - when the AI is unavailable, the response is clearly labelled rule-only and
     treated as limited guidance.

### Safety guidance

Guidance is practical, prioritised, and situation-specific. Immediate physical
danger takes priority: get somewhere safer, consider contacting a trusted person
or local emergency help, and do not assume the person's device is safe. Kelela
never automatically contacts anyone and never invents emergency numbers, laws,
organisations, or statistics.

### Privacy guarantees

The description is processed **in memory**. It is never written to PostgreSQL,
never added to an audit event, and never logged; there is no third-party
analytics, and neither prompts nor responses are retained in logs. Errors are
generic and never echo submitted text. No incident is created automatically —
saving an incident remains an explicit user action. Request size is bounded and
the endpoint is rate-limited. API keys are read from the environment only and
are never logged or returned.

---

## 12. Frontend integration contract

The frontend builds independently. A typed client lives at `src/lib/api.ts`;
the ActionBridge interface (`src/components/actionbridge/`) is wired to the
analysis endpoint, while authentication and incident pages still use local
demonstration state.

- **Base URL:** `NEXT_PUBLIC_API_BASE_URL` (default `http://localhost:8000`),
  with routes under `/api/v1`.
- **Credentials:** all requests use `credentials: "include"`; the browser sends
  the HttpOnly `kelela_session` cookie automatically.
- **CSRF:** read the `kelela_csrf` cookie and send it as the `X-CSRF-Token`
  header on POST/PATCH/DELETE.
- **CORS:** the backend allows exactly one origin (`FRONTEND_ORIGIN`,
  default `http://localhost:3000`) with credentials.
- **Errors:** `ApiError` mirrors the `{ "error": { code, message, details } }`
  envelope.
- **Enum mapping:** backend values are snake_case (`image_abuse`,
  `in_progress`); frontend domain types use kebab-case (`image-abuse`,
  `in-progress`). `CATEGORY_TO_API`, `STATUS_TO_API`, `PRIORITY_TO_API`, and the
  `*FromApi` helpers convert between them.

Example:

```ts
import { actionbridgeApi, authApi, incidentsApi } from "@/lib/api";

await authApi.login({ email, password });       // sets session + CSRF cookies
const incidents = await incidentsApi.list({ status: "open" });
const created = await incidentsApi.create({ title: "Harassment report" });
await authApi.logout();                          // revokes the session

// ActionBridge (no account required)
const analysis = await actionbridgeApi.analyze({
  description: "He keeps messaging me from new accounts and wants money.",
  language: "en",
  context: { demands_made: true },
});
```

---

## 13. Known limitations

- **Not production-hardened.** No TLS termination, no reverse proxy, no
  deployment configuration, and no external security certification is claimed.
- **Rate limiting is per-process.** It resets on restart and does not coordinate
  across multiple workers or hosts.
- **Audit events are not tamper-evident.** They are ordinary rows; immutability
  and signing are future work.
- **Evidence records are metadata only.** No files are uploaded, stored,
  encrypted, or verified in this phase.
- **Incident notes** are modelled but not yet exposed through the API.
- A single database role with full table ownership is used; finer-grained DB
  privileges are future work.
- **ActionBridge language quality.** English handling is well covered. Amharic
  and Latin-script Amharish are supported by the rule engine and the prompt, but
  have only been exercised with a small number of synthetic examples and should
  be treated as lower-confidence until evaluated with more real material.
- **ActionBridge is decision support, not a determination.** Its categories and
  risk levels are cautious labels for guidance only — not a diagnosis, a legal
  conclusion, or a calibrated probability.

---

## 14. Next phase

Phase 4 (suggested) builds on this foundation:

1. Incident notes API and timeline.
2. Evidence metadata API (still no file storage), with integrity-hash design.
3. Frontend integration: replace mock auth and incident state with the live API.
4. Structured, tamper-evident audit logging.
5. Deployment hardening: HTTPS, trusted proxy handling, distributed rate
   limiting, and secret management.
