# Autonomous SRE Incident Commander

An AI-powered Site Reliability Engineering incident management system built with FastAPI, LangChain, LangGraph, Prometheus, Alertmanager, PostgreSQL, SQLite, and Streamlit.

The system detects monitoring alerts, investigates incidents with a multi-agent workflow, prepares a remediation proposal, waits for human approval, executes an allowlisted action, and verifies recovery.

## Project status

This is a locally validated demonstration project. The Docker deployment is intended to run on a developer's own computer with Docker Desktop. It is not a public internet deployment or a production-ready managed service. Review the security, secrets, resource limits, and remediation boundaries before adapting it to other environments.

## Features

- Prometheus metrics collection and alert rules.
- Alert delivery through Alertmanager.
- Multi-agent incident investigation using LangGraph.
- Evidence collection from application logs and Prometheus metrics.
- Root-cause reporting and investigation review.
- Separate remediation workflow with deterministic policy checks.
- Human approval before supported remediation actions execute.
- Restricted Docker restart proxy; FastAPI does not receive the Docker socket.
- Recovery verification and alert-clearance checks.
- Incident history and audit events in SQLite.
- Persistent workflow checkpoints.
- PostgreSQL application database.
- Streamlit operator dashboard.
- Bearer-token protection for application APIs and a separate Alertmanager webhook token.

## Architecture

```mermaid
flowchart TD
    U[Operator] --> UI[Streamlit dashboard]
    UI --> API[FastAPI service]
    P[Prometheus] --> AM[Alertmanager]
    AM -->|Authenticated webhook| API
    API --> I[LangGraph investigation]
    I --> E[Metrics and log evidence]
    E --> R[Investigation report and review]
    R --> H[Human approval in dashboard]
    H --> W[LangGraph remediation workflow]
    W --> C[Policy and safety checks]
    C -->|Approved allowlisted action| RP[Restricted Docker restart proxy]
    RP --> PG[PostgreSQL container]
    API --> DB[(SQLite incident history)]
    W --> CP[(SQLite workflow checkpoints)]
    API --> PG
    P --> API
```

Investigation and remediation are separate workflows. Investigation agents collect evidence and prepare recommendations; they do not execute remediation. The remediation workflow applies application-side policy checks and requires an explicit human approval decision. The restart proxy exposes only its fixed, authenticated operation to the application network.

## Monitored incident scenarios

| Alert | Description |
|---|---|
| `ApplicationHTTP500` | Detects HTTP 500 responses from application endpoints. |
| `PostgreSQLDown` | Detects PostgreSQL connectivity problems reported by the application health metric. |
| `APIHighLatency` | Detects sustained high p95 API latency after the configured observation threshold is met. Health-check endpoints are excluded. |
| `HighCPUUsage` | Detects sustained high CPU utilization on the monitored Windows host when Windows Exporter is available. |

The application also includes controlled demonstration endpoints and simulation controls. Use them only in the intended local demonstration environment.

## Technology stack

- Python 3.11
- FastAPI and Uvicorn
- LangChain and LangGraph
- Groq chat model integration through `ChatGroq`
- Prometheus and Alertmanager
- PostgreSQL 16 and SQLite
- Streamlit
- Docker and Docker Compose v2
- Windows Exporter (optional host metrics)

## Repository structure

| File | Purpose |
|---|---|
| `app.py` | FastAPI service, metrics, alert ingestion, incident lifecycle, and remediation endpoints. |
| `dashboard.py` | Streamlit operator dashboard. |
| `investigation_graph.py` | Investigation workflow, evidence analysis, report generation, and review. |
| `remediation_graph.py` | Approval-gated remediation workflow and recovery verification. |
| `docker_restart_proxy.py` | Narrowly scoped, authenticated Docker restart proxy. |
| `Dockerfile` | Builds the application image. |
| `compose.yaml` | PostgreSQL, Prometheus, and Alertmanager infrastructure services. |
| `compose.app.yaml` | FastAPI, Streamlit, and restricted restart-proxy services. |
| `prometheus.yml` | Prometheus scrape and alerting configuration. |
| `alert_rules.yml` | Prometheus alert rules. |
| `alertmanager.yml` | Authenticated Alertmanager webhook configuration. |
| `.dockerignore` | Excludes local secrets, databases, logs, tests, and caches from the image build context. |
| `.env.example` | Safe template for application environment variables. |
| `requirements.txt` | Pinned Python dependencies for the application and tests. |
| `monitor.py` | Monitoring helper. |
| `check_incidents.py` | Incident inspection helper. |
| `test_investigation.py` | Investigation workflow tests. |
| `test_rejection.py` | Remediation rejection tests. |
| `test_remediation.py` | Remediation workflow tests. |
| `test_self_correction.py` | Self-correction workflow tests. |

## Run the project with Docker (Windows)

### Prerequisites

- Windows with Docker Desktop installed and running.
- Docker Compose v2 (included with current Docker Desktop installations).
- A Groq API key for the investigation agents.
- No AWS, Azure, GCP, paid hosting, or paid infrastructure is required for this local deployment.

### 1. Clone the Docker-enabled branch

The Docker-enabled version is on the `public-release` branch:

```powershell
# Clone the Docker-enabled project branch
git clone --branch public-release https://github.com/S-MadhavaReddy/autonomous-sre-incident-commander.git

# Enter the project directory
Set-Location .\autonomous-sre-incident-commander
```

### 2. Configure the application secrets

Create your private local `.env` file from the example:

```powershell
# Create a local environment file; this file is ignored by Git
Copy-Item .env.example .env

# Open it and replace every placeholder with your own values
notepad .env
```

Set your own values for `GROQ_API_KEY`, `SRE_API_TOKEN`, and `ALERTMANAGER_WEBHOOK_TOKEN`. Use different, long random values for the API and Alertmanager tokens. Keep `LANGSMITH_TRACING=false` unless you intentionally configure LangSmith.

### 3. Create the PostgreSQL environment file

Create `.env.postgres` in the project root. Replace the password placeholder with a strong, unique local password:

```powershell
@'
POSTGRES_USER=sre_app
POSTGRES_PASSWORD=replace_with_a_strong_unique_password
POSTGRES_DB=sre_application_db
'@ | Set-Content -Encoding ascii .env.postgres

# Open the file and set your own database password
notepad .env.postgres
```

### 4. Create the restricted proxy environment file

Create `.env.docker-proxy` with a separate long random token. This same token is read by FastAPI and the restricted proxy:

```powershell
@'
DOCKER_RESTART_PROXY_TOKEN=replace_with_a_different_long_random_token
'@ | Set-Content -Encoding ascii .env.docker-proxy

# Open the file and set your own proxy token
notepad .env.docker-proxy
```

Do not reuse the PostgreSQL password, API token, or Alertmanager token as the proxy token.

### 5. Create the local SQLite files if needed

The application stores incident history and LangGraph checkpoints in two local SQLite files. Create empty files only when they do not already exist:

```powershell
# Preserve existing databases; create only missing files
foreach ($db in @(".\incidents.db", ".\remediation_checkpoints.db")) {
    if (-not (Test-Path $db)) {
        New-Item -ItemType File -Path $db | Out-Null
    }
}
```

Do not replace existing database files with empty files. The files are mounted into the FastAPI container and the application initializes its database schema.

### 6. Start infrastructure first

The first Compose project creates PostgreSQL, Prometheus, Alertmanager, the shared Docker network, and persistent named volumes:

```powershell
# Validate the infrastructure Compose configuration
docker compose -f .\compose.yaml config --quiet

# Start PostgreSQL, Prometheus, and Alertmanager
docker compose -f .\compose.yaml up -d
```

### 7. Build and start the application

The application Compose project uses the network created by the infrastructure project:

```powershell
# Validate the application Compose configuration
docker compose -f .\compose.app.yaml config --quiet

# Build the image and start FastAPI, Streamlit, and the restricted proxy
docker compose -f .\compose.app.yaml up -d --build
```

### 8. Verify and open the local services

```powershell
# Show the running containers
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# Check FastAPI health and PostgreSQL connectivity
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

Expected health values are `status: ok` and `postgres: connected`.

| Component | Local address |
|---|---|
| Streamlit dashboard | [http://localhost:8501](http://localhost:8501) |
| FastAPI health | [http://localhost:8000/health](http://localhost:8000/health) |
| Prometheus | [http://localhost:9090](http://localhost:9090) |
| Prometheus targets | [http://localhost:9090/targets](http://localhost:9090/targets) |
| Alertmanager | [http://localhost:9093](http://localhost:9093) |
| PostgreSQL | `127.0.0.1:5433` |

The API, dashboard, Prometheus, Alertmanager, and PostgreSQL host ports are bound to loopback. They are intended for access from the local computer, not direct public internet access. The restart proxy is available only inside the Docker network and is not published to a host port.

Windows Exporter is optional. Install and run it on the Windows host if you want the Windows CPU alert to receive host metrics at `host.docker.internal:9182`.

## Routine Docker operations

Run these commands from the project root.

### View service status and logs

```powershell
# Show infrastructure services
docker compose -f .\compose.yaml ps

# Show application services
docker compose -f .\compose.app.yaml ps

# View application logs
docker compose -f .\compose.app.yaml logs --tail 100 api dashboard docker-restart-proxy
```

### Stop services without deleting persistent data

```powershell
# Stop application services
docker compose -f .\compose.app.yaml stop

# Stop infrastructure services
docker compose -f .\compose.yaml stop
```

Start them again using the two `up -d` commands in the setup instructions. Do not use `down -v` or volume-pruning commands for routine maintenance; those can delete persistent database and monitoring data.

## Run the tests

After installing the dependencies in a Python 3.11 environment, run the test suite:

```powershell
# Run all project tests
python -m pytest -q
```

## Data persistence

- `incidents.db` and `remediation_checkpoints.db` are bind-mounted from the project directory into the FastAPI container.
- PostgreSQL, Prometheus, and Alertmanager data are stored in Docker Compose named volumes.
- Do not delete or replace these files or volumes while services are using them.
- Keep private backups outside the repository. Never commit database files, SQL dumps, or backup folders.

## Security and operational notes

- Never commit `.env`, `.env.postgres`, `.env.docker-proxy`, API keys, database passwords, or webhook tokens.
- Commit only placeholder values in `.env.example`.
- Investigation agents collect evidence and prepare recommendations; they do not execute remediation.
- Remediation is restricted to supported actions and requires human approval.
- Only the restricted proxy receives the Docker Engine socket. Do not mount the Docker socket into FastAPI or expose the proxy port on the host.
- Do not expose the API, dashboard, monitoring services, or PostgreSQL directly to the public internet without a separate security design.
- Review secrets, network access, data retention, and remediation policies before adapting this demonstration to another host or production environment.

## License

This repository does not currently include a license file. Until a license is added, all rights remain with the copyright holder and reuse is not granted by an open-source license.
