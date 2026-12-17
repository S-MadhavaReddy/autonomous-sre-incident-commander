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
- FastAPI and Uvicorn
- LangChain and LangGraph
- Groq chat model integration through `ChatGroq`
- Prometheus and Alertmanager
- PostgreSQL 16 and SQLite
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
| `requirements.txt` | Pinned Python dependencies for the application and tests. |
| `.env.example` | Safe template showing the application environment variables to configure. |
| `.gitignore` | Excludes local secrets, databases, logs, caches, and environment artifacts from Git. |
| `test_investigation.py` | Investigation workflow tests. |
| `test_rejection.py` | Remediation rejection tests. |
| `test_remediation.py` | Remediation workflow tests. |
| `test_self_correction.py` | Self-correction workflow tests. |

## Local setup

The instructions below use Windows PowerShell and Python 3.11.

### 1. Clone the repository

```powershell
# Download the public project repository
git clone https://github.com/S-MadhavaReddy/autonomous-sre-incident-commander.git

# Enter the project directory
cd autonomous-sre-incident-commander
```

### 2. Create a virtual environment and install dependencies

```powershell
# Create a project-specific Python environment
py -3.11 -m venv .venv

# Activate the environment
.\.venv\Scripts\Activate.ps1

# Install the dependencies pinned for this project
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure application environment variables

Copy the example file to `.env`:

```powershell
# Create a private local environment file from the published template
Copy-Item .env.example .env
```

Edit `.env` and replace the placeholder values with your own credentials. The required settings are:

- `GROQ_API_KEY` for the Groq model used by the investigation workflow.
- `SRE_API_TOKEN` for FastAPI endpoint authentication.
- `ALERTMANAGER_WEBHOOK_TOKEN` for Alertmanager webhook authentication.

LangSmith tracing is optional. Set `LANGSMITH_TRACING=true` and provide your own `LANGSMITH_API_KEY` only when you want tracing enabled. Keep the API token and webhook token separate.

### 4. Configure PostgreSQL credentials

Create a local `.env.postgres` file in the project root. Add values for the PostgreSQL container:

```dotenv
POSTGRES_USER=sre_app
POSTGRES_PASSWORD=choose_a_strong_local_password
POSTGRES_DB=sre_application_db
```

Use your own strong password. Do not commit `.env` or `.env.postgres` to GitHub. The `.gitignore` file excludes both.

### 5. Start the infrastructure services

Review `compose.yaml` before starting Docker Compose on a new machine. The current configuration references pre-existing external Prometheus and Alertmanager data volumes whose names are specific to the validated development environment. Those volumes may not exist on another machine; configure suitable local persistent volumes before starting the stack.

After configuring the volumes and both environment files, start the infrastructure services:

```powershell
# Start PostgreSQL, Prometheus, and Alertmanager
docker compose up -d
```

The project also uses Windows Exporter for host metrics. Install and run Windows Exporter on the Windows host when testing CPU monitoring, and ensure it is available at the configured port.

### 6. Start the application

Start FastAPI in one terminal:

```powershell
# Start the FastAPI service
uvicorn app:app --host 127.0.0.1 --port 8000
```

Start the Streamlit dashboard in a separate terminal:

```powershell
# Start the operator dashboard
streamlit run dashboard.py
```

## Local service addresses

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

## Tests

After installing the dependencies and configuring the environment required by the tests, run:

```powershell
# Run the complete test suite
python -m pytest -q
```

## Security and operational notes

- Never commit `.env`, `.env.postgres`, API keys, database passwords, or webhook tokens.
- Publish `.env.example` only with placeholder values. Each developer must create their own private `.env` file.
- Do not expose the API, Prometheus, Alertmanager, PostgreSQL, or Streamlit dashboard directly to the public internet without an appropriate security design.
- Investigation agents are limited to evidence collection and analysis. They must not execute remediation.
- Remediation is restricted to supported, allowlisted operations and requires human approval.
- Recovery verification is required before automated incident resolution.
- Review local service addresses, Docker volumes, and security settings before adapting the project to another host or production environment.

## License

This repository does not currently include a license file. Until a license is added, all rights remain with the copyright holder and reuse is not granted by an open-source license.
