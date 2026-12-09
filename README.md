# AEGIS AI — Autonomous Cybersecurity Investigation & Response Agent

**Tagline:** *Detect. Investigate. Verify. Respond.*

AEGIS AI is a lightweight, deployment-ready autonomous cybersecurity investigation platform built with FastAPI, Google Gemini function calling (`google-genai`), Pydantic, and an accessible vanilla JavaScript SOC dashboard.

## Features

- **Autonomous Gemini Investigation Loop**: Uses Google Gemini function calling (`automatic_function_calling` disabled so the backend enforces budgets, timeouts, validation, and real-time timeline tracking).
- **Read-Only Investigation Tools**:
  - `threat_detection_tool`: Detects repeated failed authentication bursts, unauthorized/denied access, and privilege-sensitive events.
  - `log_correlation_tool`: Correlates events across timestamps, IPs, and usernames (including failed logins followed by success, multi-account password spraying, and distributed attempts).
  - `ip_analysis_tool`: Profiles IP frequency, failure ratios, and unique affected accounts strictly within the uploaded dataset (never fabricates external reputation or geolocation).
  - `risk_assessment_tool`: Produces transparent, additive 0–100 risk scores mapped to `Low`, `Medium`, `High`, and `Critical`.
  - `evidence_verification_tool`: Validates candidate findings against real `event_id` records and rejects unsupported claims.
- **Multi-Format Log Processing**: Normalizes **CSV**, **JSON / NDJSON**, and **documented plain-text logs** while preserving `original_event_id` for evidence traceability.
- **Security Controls**: Rejects oversized/malformed/binary files, redacts embedded credentials before LLM exposure, flags and neutralizes prompt-injection payloads inside logs, enforces strict CSP/security headers, and requires human review for all response actions.
- **Interactive Dark SOC Dashboard**: Drag-and-drop upload, synthetic dataset selector and preview, live agent tool execution timeline, Canvas event activity and severity charts, clickable evidence inspection panel, human review workflow, and downloadable JSON reports.

## Documented Plain-Text Log Format

Each non-comment line must begin with an ISO-8601 UTC timestamp followed by `key=value` pairs:

```text
2026-12-09T03:40:01Z id=FTS-001 type=authentication src=203.0.113.88 dst=10.0.1.20 user=bob.patel action=web_login status=failed msg="Invalid credentials supplied"
```

## Quick Start (Local Ubuntu / CPU-Only)

1. **Create and activate a virtual environment**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. **Configure environment variables**

```bash
cp .env.example .env
# Edit .env or export GEMINI_API_KEY in your shell:
export GEMINI_API_KEY="your-real-gemini-api-key"
```

3. **Run the application**

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Open `http://127.0.0.1:8080` in your browser.

## Running Automated Tests

```bash
.venv/bin/pytest -v
```

All unit and API integration tests run offline using deterministic scripted Gemini responses (`ScriptedGeminiClient`), verifying log parsing, validation, threat detection, correlation, risk scoring, evidence verification, prompt-injection defense, API failure handling, and dashboard endpoints.

## Docker & Google Cloud Run Deployment

### Build and Run Locally with Docker

```bash
docker build -t aegis-ai:latest .
docker run --rm -p 8080:8080 -e GEMINI_API_KEY="your-key" aegis-ai:latest
```

### Deploy to Google Cloud Run

```bash
gcloud run deploy aegis-ai \
  --source . \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_MODEL=gemini-3.5-flash-lite \
  --set-secrets GEMINI_API_KEY=GEMINI_API_KEY:latest
```

*(Note: Do not create paid cloud resources without explicit approval.)*

## Architecture Documentation

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the modular system diagram, agent loop details, and security guardrails.
