# 🛡️ AEGIS AI
### Autonomous Cybersecurity Investigation & Response Agent

**Detect. Investigate. Verify. Respond.**

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Google Gemini](https://img.shields.io/badge/Google-Gemini-4285F4?logo=google&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-29%20Passed-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

**PromptWars × Rungta University 2026**

**Selected Theme:** Autonomous Systems — Build an AI Agent That Gets Things Done

**Developer:** Shailesh Kumar Gupta

## 🌐 Live Application

- **Live Demo:** https://aegis-ai-six-beryl.vercel.app/
- **Backend:** https://aegis-ai-backend-2fk8.onrender.com/
- **GitHub:** https://github.com/shailesh-kumar-gupta-06/AEGIS-AI

---

## 1. Problem Statement

Modern organizations generate large volumes of security logs every day. Identifying suspicious activities, correlating events, assessing risks, verifying evidence, and preparing incident reports often requires significant manual effort from cybersecurity analysts.

Small organizations, educational institutions, and resource-constrained security teams may lack dedicated Security Operations Centers (SOCs) and experienced security professionals.

Traditional rule-based monitoring systems can identify predefined patterns but often lack adaptive investigation capabilities and contextual decision-making.

## 2. Proposed Solution

AEGIS AI is a lightweight autonomous cybersecurity investigation platform that combines Google Gemini function calling with deterministic security analysis tools.

Instead of following a fixed investigation sequence, the AI agent dynamically selects relevant tools, observes their outputs, determines subsequent investigation steps, verifies findings against actual security events, and prepares actionable response recommendations.

The system maintains human oversight and does not automatically execute destructive containment actions.

## 3. Key Objectives

- Reduce manual security investigation effort.
- Enable autonomous multi-step decision-making.
- Detect and correlate suspicious security activities.
- Generate transparent, evidence-grounded findings.
- Minimize unsupported AI-generated security claims.
- Maintain security, privacy, and human accountability.
- Provide an accessible and lightweight SOC dashboard.

## 4. System Architecture

```mermaid
flowchart TD
    A[Security Logs / Synthetic Dataset] --> B[Input Validation]
    B --> C[Log Normalization and Credential Redaction]
    C --> D[Indexed Security Events]
    D --> E[Google Gemini Autonomous Agent]
    E --> F[Threat Detection]
    E --> G[Log Correlation]
    E --> H[IP Analysis]
    E --> I[Risk Assessment]
    F --> J[Tool Observations]
    G --> J
    H --> J
    I --> J
    J --> E
    E --> K[Evidence Verification]
    K --> L[Investigation Report]
    L --> M[Human Review]
    M --> N[Report Export]
```

## 5. Autonomous Agent Workflow

1. Ingest and validate security logs.
2. Normalize events into a consistent structured format.
3. Redact recognized sensitive credentials.
4. Provide bounded security context to Google Gemini.
5. Dynamically select relevant investigation tools.
6. Execute validated read-only tool calls.
7. Observe results and determine subsequent actions.
8. Verify candidate findings against actual event evidence.
9. Generate a structured investigation report.
10. Present response recommendations for human review.

The investigation loop enforces execution budgets, timeouts, validated tool arguments, duplicate-call protection, and controlled termination.

## 6. Investigation Tools

| Tool | Responsibility |
|---|---|
| `threat_detection_tool` | Detect repeated authentication failures, denied access, and privilege-sensitive activities. |
| `log_correlation_tool` | Correlate related events across timestamps, IP addresses, and user accounts. |
| `ip_analysis_tool` | Analyze IP frequency, failure ratios, and affected accounts within the supplied dataset. |
| `risk_assessment_tool` | Calculate transparent risk scores between 0 and 100. |
| `evidence_verification_tool` | Verify candidate findings against actual security events and reject unsupported claims. |

All investigation tools operate in read-only mode.

## 7. Key Features

### Autonomous Investigation

- Google Gemini function calling.
- Adaptive multi-step investigation.
- Dynamic tool selection.
- Live tool execution timeline.
- Bounded investigation execution.

### Cybersecurity Intelligence

- Brute-force authentication detection.
- Password-spraying detection.
- Failed authentication followed by successful login.
- Suspicious privilege escalation attempts.
- Multi-account and distributed activity correlation.
- Dataset-scoped IP analysis.

### Evidence-Grounded Analysis

- Event-level evidence traceability.
- Preservation of original event identifiers.
- Semantic evidence verification.
- Confirmed and suspected finding classification.
- Rejection of unsupported findings.

### Security Operations Dashboard

- Interactive dark SOC interface.
- Drag-and-drop log ingestion.
- Synthetic dataset selection and preview.
- Risk and severity visualization.
- Agent activity monitoring.
- Incident and evidence inspection.
- Human review workflow.
- Downloadable JSON investigation reports.

## 8. Technology Stack

| Layer | Technology |
|---|---|
| AI-assisted development | Google Antigravity |
| Autonomous AI agent | Google Gemini |
| Model | Gemini 3.5 Flash Lite |
| AI integration | Google Gen AI SDK |
| Backend | Python, FastAPI |
| Data validation | Pydantic |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Visualization | HTML Canvas |
| Testing | Pytest |
| Containerization | Docker |
| Version control | Git and GitHub |
| Frontend hosting | Vercel |
| Backend hosting | Render |

## 9. Google Technologies

### Google Antigravity

Used as the primary AI-assisted development environment during PromptWars for project implementation, debugging, testing, and interface development.

### Google Gemini

Powers the autonomous investigation agent through function calling, contextual decision-making, adaptive tool selection, and multi-step investigation orchestration.

### Google AI Studio

Used to configure Gemini API access for the application.

## 10. Supported Log Formats

- CSV
- JSON
- NDJSON
- Documented plain-text logs

**Input limits:**

- Maximum file size: 2 MB.
- Maximum normalized events: 5,000.
- UTF-8 encoded input.

### Plain-Text Log Format

Each non-comment line must begin with an ISO-8601 UTC timestamp followed by key-value pairs.

```text
2026-12-09T03:40:01Z id=FTS-001 type=authentication src=203.0.113.88 dst=10.0.1.20 user=bob.patel action=web_login status=failed msg="Invalid credentials supplied"
```

## 11. Built-in Demonstration Scenarios

| Scenario | Events | Expected Severity |
|---|---:|---|
| Normal Authentication Activity | 10 | Low |
| Brute-Force Authentication Attempts | 9 | High |
| Suspicious Multi-Account Spraying | 7 | High |
| Mixed Normal & Suspicious Activity | 13 | Critical |

All built-in demonstration datasets are synthetic.

## 12. Security and Privacy

AEGIS AI incorporates security controls designed to protect the investigation workflow and reduce unsafe AI behavior.

- Server-side API key management.
- Environment-based secret configuration.
- File type and size validation.
- Malformed and binary input rejection.
- Recognized credential redaction.
- Prompt-injection detection and mitigation.
- Signed session cookies.
- Investigation-specific access tokens.
- Session-based investigation isolation.
- Rate limiting and global Gemini call budgets.
- Concurrency controls.
- Backend security headers.
- Read-only investigation tools.
- Human-supervised response recommendations.

Uploaded logs are treated as untrusted forensic data, not executable instructions.

Users should upload synthetic or appropriately sanitized logs. Automated redaction cannot guarantee the removal of every sensitive data type.

## 13. Testing and Validation

**Latest reported local automated test result: 29/29 tests passed.**

The automated test suite uses deterministic scripted Gemini responses to provide reproducible offline testing.

Test coverage areas include:

- Log parsing and normalization.
- Input validation.
- Threat detection.
- Event correlation.
- Risk assessment.
- Semantic evidence verification.
- Prompt-injection mitigation.
- Unauthorized investigation access.
- Cross-session isolation.
- Rate limiting.
- Concurrent investigation handling.
- Large dataset processing.
- Agent failure handling.
- API integration.

### Run Automated Tests

```bash
.venv/bin/pytest -v
```

### Observed Investigation Performance

The following measurements were recorded during earlier local live Gemini integration testing.

| Scenario | Risk Score | Severity | Duration |
|---|---:|---|---:|
| Normal Authentication | 0 | Low | 5.01 s |
| Brute Force | 60 | High | 8.63 s |
| Failed Then Successful Login | 50 | Medium | 12.60 s |
| Multi-Account Spraying | 67 | High | 8.67 s |
| Mixed Activity | 92 | Critical | 17.36 s |
| Prompt-Injection Test | 55 | Medium | 17.66 s |

**Average observed duration:** approximately 11.66 seconds.

These are individual development measurements, not guaranteed production latency or formal accuracy benchmarks. Results may vary with model behavior, dataset characteristics, network latency, and API availability.

## 14. Project Structure

```text
AEGIS-AI/
├── app/
│   ├── __init__.py
│   ├── agent.py
│   ├── config.py
│   ├── datasets.py
│   ├── log_parser.py
│   ├── main.py
│   ├── report_generator.py
│   ├── schemas.py
│   ├── security.py
│   └── tools.py
├── datasets/
├── docs/
│   └── ARCHITECTURE.md
├── frontend/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── tests/
├── .dockerignore
├── .env.example
├── .gitignore
├── Dockerfile
├── LICENSE
├── README.md
├── pyproject.toml
├── requirements.txt
└── vercel.json
```

## 15. Local Installation

### Prerequisites

- Python
- Git
- Gemini API key
- Docker (optional)

### Clone the Repository

```bash
git clone https://github.com/shailesh-kumar-gupta-06/AEGIS-AI.git
cd AEGIS-AI
```

### Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Configure Environment Variables

```bash
cp .env.example .env
```

Configure the following values inside `.env`:

```env
GEMINI_API_KEY=your-gemini-api-key
GEMINI_MODEL=gemini-3.5-flash-lite
```

Never commit actual API keys or the `.env` file to version control.

### Start the Application

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Open http://127.0.0.1:8080 in your browser.

## 16. Deployment Architecture

```mermaid
flowchart LR
    A[User Browser] --> B[Vercel Frontend]
    B --> C[Render FastAPI Backend]
    C --> D[Google Gemini API]
    C --> E[Investigation Tools]
    E --> C
    D --> C
    C --> B
```

### Current Deployment

- Vercel hosts the frontend dashboard.
- Render hosts the Dockerized FastAPI backend.
- Vercel rewrites forward API and health requests to the backend.
- Gemini credentials remain on the backend server.
- Frontend requests use same-origin API paths.

### Docker Deployment

```bash
docker build -t aegis-ai:latest .
docker run --rm -p 8080:8080 --env-file .env aegis-ai:latest
```

### Optional Google Cloud Run Deployment

The containerized architecture also supports deployment to Google Cloud Run, subject to cloud resource configuration and availability.

```bash
gcloud run deploy aegis-ai \
  --source . \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_MODEL=gemini-3.5-flash-lite \
  --set-secrets GEMINI_API_KEY=GEMINI_API_KEY:latest
```

## 17. Why AEGIS AI Fits Autonomous Systems

AEGIS AI demonstrates autonomous behavior through:

- Independent investigation decisions.
- Dynamic tool selection based on observations.
- Multi-step execution and feedback loops.
- Context-aware investigation.
- Evidence-based verification.
- Controlled execution budgets.
- Human-supervised response recommendations.

The system combines AI-driven orchestration with deterministic security tools rather than relying solely on conversational AI responses.

## 18. Current Limitations

- Investigation performance depends on Gemini API availability and quotas.
- Free-tier backend hosting may introduce cold-start delays.
- Investigation storage is currently in-memory and is not durable across server restarts.
- IP analysis is limited to the supplied dataset.
- No external threat intelligence or live endpoint monitoring is currently integrated.
- Human review records decisions but does not establish authenticated analyst identity.
- The application is a hackathon prototype, not a production-certified SIEM or SOAR platform.

## 19. Future Roadmap

- Persistent investigation storage.
- Authenticated analyst accounts and role-based access.
- Real-time security log ingestion.
- External threat intelligence integration.
- MITRE ATT&CK technique mapping.
- Multi-agent investigation orchestration.
- Enterprise SIEM integration.
- Expanded detection benchmarks and accuracy evaluation.
- Privacy-preserving enterprise deployment.

## 20. Responsible AI

AEGIS AI is designed for defensive cybersecurity investigation.

The system does not automatically modify firewalls, block IP addresses, disable accounts, or execute destructive remediation commands.

Security findings are grounded in available log evidence, and response recommendations remain subject to human judgment.

## 21. Architecture Documentation

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for additional architecture details, agent orchestration, and security guardrails.

## 22. License

This project is licensed under the MIT License.

## 23. Author

**Shailesh Kumar Gupta**

B.Tech Computer Science and Engineering

Cybersecurity | Artificial Intelligence | Agentic Systems

Built during PromptWars × Rungta University 2026 using Google Antigravity and Google Gemini.

---

**AEGIS AI — Detect. Investigate. Verify. Respond.**

Intelligent autonomy with evidence, security, and human accountability.


## Quality Assurance

- 49 automated tests passing.
- 86% backend coverage with branch measurement enabled.
- 92% report generator coverage.
- 87% security module coverage.
- Automated GitHub Actions CI configuration.
- Bounded AI tool responses.
- Evidence-grounded executive summaries.
- Verified incident response targets.
- Credential redaction before log truncation.
- Enhanced accessibility and ARIA labels.

### Run tests with coverage

```bash
pip install -r requirements-dev.txt
python -m pytest --cov=app --cov-branch --cov-report=term-missing -q
```

Coverage results are from local automated testing.
Live Gemini integration requires a valid API key.
