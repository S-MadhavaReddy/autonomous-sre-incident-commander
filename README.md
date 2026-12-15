# Autonomous SRE Incident Commander

An AI-powered site reliability engineering incident management system built with LangGraph, LangChain, Prometheus, and FastAPI. It combines multi-agent incident investigation with policy-controlled remediation, human approval, and recovery verification.

The workflow detects an alert, gathers evidence, investigates the likely cause, prepares a remediation proposal, requests operator approval, executes an allowed action, and verifies recovery before resolving the incident.

## Project status

This repository contains a validated demonstration implementation. Remediation actions and test endpoints are designed for the configured development environment. Review the configuration and safety boundaries before adapting the project to other infrastructure.

## Features

- Monitoring and alerting with Prometheus and Alertmanager.
- Multi-agent incident investigation using LangGraph.
- Evidence collection from application logs and Prometheus metrics.
- Root-cause reporting and investigation review.
- Separate remediation workflow with deterministic policy checks.
- Human approval before supported remediation actions are executed.
- Recovery verification and alert-clearance checks.
- Incident history and event audit trail stored in SQLite.
- Persistent workflow checkpoints for resumable remediation.
- Streamlit dashboard for incident monitoring and operator actions.
- Bearer-token protection for application APIs and a separate token for Alertmanager webhooks.

## Architecture

```mermaid
flowchart TD
    A[FastAPI application and Windows host] -->|Metrics| P[Prometheus]
    P -->|Firing and resolved alerts| M[Alertmanager]
    M -->|Authenticated webhook| F[FastAPI incident service]
    F --> I[LangGraph investigation workflow]
    I --> E[Metrics and log evidence]
    E --> R[Root-cause report and review]
    R --> H[Operator review in Streamlit]
    H -->|Approval decision| W[LangGraph remediation workflow]
    W --> C[Policy checks and proposal review]
    C -->|Allowed action| X[Remediation through FastAPI]
    X --> V[Recovery verification]
    V -->|Verified and alert cleared| F
    F --> D[(SQLite incident history)]
    W --> S[(SQLite workflow checkpoints)]
    H --> O[Streamlit operator dashboard]
```

Investigation and remediation are separate workflows. Investigation agents collect evidence and prepare recommendations; they do not execute remediation. The remediation workflow checks the proposed action against application-side rules and requires an explicit human approval decision before execution.

## Monitored incident scenarios

| Alert | Description |
|---|---|
| `ApplicationHTTP500` | Detects HTTP 500 responses from application endpoints. |
| `PostgreSQLDown` | Detects PostgreSQL connectivity problems reported by the application health metric. |
| `APIHighLatency` | Detects sustained high p95 API latency after the configured observation threshold is met. Health-check endpoints are excluded. |
| `HighCPUUsage` | Detects sustained high CPU utilization on the monitored Windows host. |

The application also includes controlled demonstration endpoints and simulation controls for selected incident scenarios. Use these only in the intended demonstration environment.

## Technology stack

- Python 3.11
- FastAPI
- LangChain and LangGraph
- Groq chat model integration through `ChatGroq`
- Prometheus and Alertmanager
- PostgreSQL 16
- SQLite
- Streamlit
- Docker Compose
- Windows Exporter

## Repository structure

| File | Purpose |
|---|---|
| `app.py` | FastAPI service, metrics, alert ingestion, incident lifecycle, and remediation endpoints. |
| `dashboard.py` | Streamlit operator dashboard. |
| `investigation_graph.py` | Investigation workflow, evidence analysis, report generation, and review. |
| `remediation_graph.py` | Approval-gated remediation workflow and recovery verification. |
| `monitor.py` | Monitoring helper. |
| `check_incidents.py` | Incident inspection helper. |
| `compose.yaml` | Docker Compose configuration for PostgreSQL, Prometheus, and Alertmanager. |
| `prometheus.yml` | Prometheus scrape and alerting configuration. |
| `alert_rules.yml` | Prometheus alert rules. |
| `alertmanager.yml` | Alertmanager webhook receiver configuration. |
| `test_investigation.py` | Investigation workflow tests. |
| `test_rejection.py` | Remediation rejection tests. |
| `test_remediation.py` | Remediation workflow tests. |
| `test_self_correction.py` | Self-correction workflow tests. |
| `.gitignore` | Excludes local secrets, databases, logs, caches, and environment artifacts from Git. |

## Configuration

Local secrets and machine-specific settings are not included in this repository. Create the environment files in the project root on your own machine. Do not commit them.

### Application environment file

Create a local `.env` file with the values required by your environment:

```dotenv
GROQ_API_KEY=your_groq_api_key
SRE_API_TOKEN=your_private_api_token
ALERTMANAGER_WEBHOOK_TOKEN=your_separate_webhook_token

# Optional LangSmith tracing configuration
LANGSMITH_TRACING=true
LANGSMITH_API_KEY=your_langsmith_api_key
LANGSMITH_PROJECT=autonomous-sre-incident-commander
LANGSMITH_ENDPOINT=https://api.smith.langchain.com

# Optional; defaults to openai/gpt-oss-120b
GROQ_MODEL=openai/gpt-oss-120b
```

### PostgreSQL environment file

Create a local `.env.postgres` file for the PostgreSQL container:

```dotenv
POSTGRES_USER=sre_app
POSTGRES_PASSWORD=choose_a_strong_local_password
POSTGRES_DB=sre_application_db
```

Use unique, strong values for all secrets. Keep the application API token and Alertmanager webhook token separate. Never add real credentials to this README, screenshots, issues, or commits.

## Running locally

The repository does not include a dependency lockfile or `requirements.txt`. Install the Python packages required by the application and test modules in your local Python environment before starting the services. Python 3.11 was used in the validated development environment.

The current local configuration uses the following service addresses:

| Component | Address |
|---|---|
| FastAPI | `http://127.0.0.1:8000` |
| FastAPI health check | `http://127.0.0.1:8000/health` |
| Prometheus metrics | `http://127.0.0.1:8000/metrics/` |
| Prometheus | `http://localhost:9090` |
| Alertmanager | `http://localhost:9093` |
| PostgreSQL | `127.0.0.1:5433` |
| Streamlit dashboard | `http://localhost:8501` |
| Windows Exporter | `http://localhost:9182` |

Start the FastAPI application from the project directory:

```bash
# Start the FastAPI service
uvicorn app:app --host 127.0.0.1 --port 8000
```

In a separate terminal, start the dashboard:

```bash
# Start the Streamlit dashboard
streamlit run dashboard.py
```

The Compose file starts PostgreSQL, Prometheus, and Alertmanager. Review its volume declarations before using it on another computer. The validated configuration refers to pre-existing external Prometheus and Alertmanager Docker volumes; those volume names may not exist on a different machine. Configure suitable local persistent volumes for that environment before starting the stack.

## Tests

The test suite is provided in the four test files listed in the repository structure. After installing the project and test dependencies, run:

```bash
# Run the complete test suite
python -m pytest -q
```

## Security and operational notes

- Do not commit `.env`, `.env.postgres`, API keys, database passwords, or webhook tokens.
- Do not expose the API, Prometheus, Alertmanager, PostgreSQL, or Streamlit dashboard directly to the public internet without an appropriate security design.
- Investigation agents are limited to evidence collection and analysis. They must not execute remediation.
- Remediation is restricted to supported, allowlisted operations and requires human approval.
- Recovery verification is required before automated incident resolution.
- Review local service addresses, Docker volumes, and security settings before adapting the project to another host or production environment.

## License

This repository does not currently include a license file. Until a license is added, all rights remain with the copyright holder and reuse is not granted by an open-source license.
