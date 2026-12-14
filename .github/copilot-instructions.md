# Engineering instructions

These instructions apply to work performed in this repository. They do not automatically configure other repositories; copy or adapt them in the Agri-Industrial Telemetry Twin repository if shared guidance is wanted there.

## Backend and machine learning

- Target Python 3.11 or newer. Keep request and response contracts strict with Pydantic v2.
- Load trained ML artifacts once during FastAPI lifespan startup. Never load a model from disk in a request handler.
- Prefer vectorized NumPy and Scikit-Learn operations for batch inference. Keep per-request work bounded and avoid unnecessary Python loops.
- Return RFC 7807 `application/problem+json` responses for HTTP validation and policy errors.
- Keep database access asynchronous. This repository currently uses `asyncpg` with TimescaleDB; do not describe it as SQLAlchemy-backed or migrate persistence without an explicit request. For new services, evaluate async SQLAlchemy against the repository's existing patterns.

## Testing and verification

- Do not present stubbed endpoints or hardcoded demo values as live backend behavior. Clearly label frontend offline/demo samples and synthetic payloads.
- Run deterministic nominal replay tests and require zero false-positive anomaly flags on the calibrated baseline.
- Test abrupt bulk-scrape detection and gradual rolling-drift detection independently.
- Exercise PII redaction, domain isolation, RFC 7807 responses, persistence behavior, and simulation endpoints with focused tests.
- Keep pytest coverage at or above 85%; CI must run Flake8, pytest with coverage, the frontend TypeScript/Vite build, and `docker compose config --quiet`.
- Verify behavior with commands or browser output. Distinguish mocked/test-client results from checks against the running Docker stack.

## Frontend and visual craft

- Prefer a restrained Linear/Datadog-style enterprise observability workbench over generic cyber-dashboard styling. Avoid Tron grids, untextured neon geometry, glowing card borders, and clipped labels.
- Use JetBrains Mono with tabular numerals for telemetry, timestamps, and JSON. Keep semantic status colors restrained and accessible.
- Lazy-load Three.js/WebGL scenes; ensure labels remain within the viewport and validate 1440×900 and 1280×800 layouts.
- Keep API, scenario, and CSV behavior intact when changing presentation. Make demo mode visibly distinct from API-connected mode.

## Repository and security hygiene

- Never commit `.env`, credentials, tokens, generated local model artifacts, or machine-specific filesystem paths.
- Keep `.env.example` limited to safe placeholders; document how to override `POSTGRES_PORT` if host port 5432 is occupied.
- Keep the README aligned with tested commands, current architecture, and real workbench screenshots. Mark synthetic examples as synthetic.
