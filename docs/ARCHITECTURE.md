# AEGIS AI — System Architecture

## Overview

**AEGIS AI** (*Detect. Investigate. Verify. Respond.*) is a lightweight, single-service autonomous cybersecurity investigation platform built for SOC analysts and resource-constrained organizations. Both the REST API and the dark-themed SOC dashboard are served from a single FastAPI application to simplify local execution and Google Cloud Run deployment.

## Component Map

```text
+-------------------------------------------------------------------+
|                   Frontend Dashboard (frontend/)                  |
|  HTML5 / CSS3 / Vanilla JS / Native Canvas Charts (No CDN deps)   |
+---------------------------------+---------------------------------+
                                  | HTTP + JSON (Same Origin)
+---------------------------------v---------------------------------+
|                     FastAPI Application (app/main.py)             |
|  - Security Headers (CSP, X-Frame-Options, nosniff)               |
|  - Bounded Upload Validation & Concurrency Semaphore              |
|  - Live Polling State Store & Evidence Inspection Endpoint        |
+----------------+--------------------------------+-----------------+
                 |                                |
+----------------v----------------+  +------------v-----------------+
|  Log Parser & Normalizer        |  |  Security Controls           |
|  (app/log_parser.py)            |  |  (app/security.py)           |
|  - CSV, JSON/NDJSON, Text       |  |  - Secret/Token Redaction    |
|  - UTF-8 & Size Checks          |  |  - Prompt Injection Guard    |
|  - Original Event ID Lineage    |  |  - Filename Sanitization     |
+----------------+----------------+  +------------+-----------------+
                 |                                |
                 +---------------+----------------+
                                 |
+--------------------------------v----------------------------------+
|            Autonomous Gemini Investigation Agent (app/agent.py)    |
|  - Google Gen AI SDK + Explicit Function Calling Loop             |
|  - Untrusted-Data Delimiters (<UNTRUSTED_LOG_DATA>)               |
|  - Bounded Tool Budget, Timeouts & Thought Filtering              |
+--------------------------------+----------------------------------+
                                 | Dynamic Tool Calls
+--------------------------------v----------------------------------+
|          Read-Only Investigation Tools (app/tools.py)             |
|  1. threat_detection_tool      4. risk_assessment_tool            |
|  2. log_correlation_tool       5. evidence_verification_tool      |
|  3. ip_analysis_tool                                              |
+--------------------------------+----------------------------------+
                                 | Verified Claims
+--------------------------------v----------------------------------+
|             Report Generator (app/report_generator.py)            |
|  - Strips Non-Existent Event IDs                                  |
|  - Separates Confirmed vs. Suspected Threats                      |
|  - Enforces Mandatory Human Review on All Actions                 |
+-------------------------------------------------------------------+
```

## Autonomous Investigation Loop

1. **Bounded Context Ingestion**: `LogDatasetIndex` summarizes event counts, top IPs/usernames, and selects a bounded sample (default max 25 events) with credentials redacted and prompt-injection patterns neutralized.
2. **Dynamic Tool Selection**: Gemini (`google-genai` SDK with `automatic_function_calling` disabled for backend control) inspects the summary and autonomously selects which read-only investigation tools to execute next.
3. **Observed Execution**: Each tool runs deterministically against the indexed dataset in Python, returning structured JSON with exact `supporting_event_ids`. Execution duration, arguments, and summaries are recorded for the live frontend timeline.
4. **Evidence Verification**: Before finalizing, the agent verifies candidate claims via `evidence_verification_tool`. Post-processing in `report_generator.py` provides a second deterministic guardrail, removing any non-existent event IDs and ensuring failed-then-success login chains are never labeled confirmed compromise on their own.
5. **Human-in-the-Loop Gate**: Every `RecommendedAction` carries `requires_human_review=True` and analysts record approval/rejection decisions via `POST /api/investigations/{id}/review`.

## Security & Efficiency Guardrails

- **Prompt Injection Defense**: Log messages are sanitized, scanned for override directives, wrapped in `<UNTRUSTED_LOG_DATA>`, and never treated as instructions.
- **No Unbounded Context Bloat**: Large datasets stay indexed in backend memory (`LogDatasetIndex`); only bounded summaries and targeted tool outputs cross the LLM boundary.
- **Read-Only Execution**: No firewall rules, shell commands, or account modifications are exposed or executed.
- **Privacy & Secrets**: `GEMINI_API_KEY` stays exclusively on the backend; passwords, JWTs, and API keys inside logs are redacted before model calls and UI evidence responses.
