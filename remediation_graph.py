# Import standard-library tools for checkpointing, timestamps, environment, and JSON.
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, TypedDict

# Load the shared local API token before making protected FastAPI requests.
from dotenv import load_dotenv

# Import HTTP requests for the FastAPI execution and health endpoints.
import requests

# Import LangGraph components for the approval-gated workflow.
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from langgraph.checkpoint.sqlite import SqliteSaver

# Keep the existing PostgreSQL action and add one narrowly scoped demo action.
ALLOWED_ACTION = "restart_postgres_container"
TEST_ERROR_ACTION = "disable_simulated_test_fault"
API_LATENCY_ACTION = "disable_simulated_api_latency_fault"
CPU_LOAD_ACTION = "stop_simulated_cpu_load"
ALLOWED_ACTIONS = {ALLOWED_ACTION, TEST_ERROR_ACTION, API_LATENCY_ACTION, CPU_LOAD_ACTION}


def is_test_error_alert_status_eligible(alert_status: Any) -> bool:
    """Allow cleanup of an active simulated /test-error fault while its incident is firing or cleared."""
    return str(alert_status or "").casefold() in {"firing", "cleared"}

# Load the operator API credential from the existing ignored .env file.
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)
SRE_API_TOKEN = os.getenv("SRE_API_TOKEN", "").strip()
FASTAPI_HEADERS = (
    {"Authorization": f"Bearer {SRE_API_TOKEN}"} if SRE_API_TOKEN else {}
)

# Define the local FastAPI and Prometheus service URLs.
FASTAPI_URL = "http://localhost:8000"
PROMETHEUS_URL = os.getenv(
    "PROMETHEUS_URL",
    "http://localhost:9090/api/v1/query"
)

# Use project-local workflow databases unless an environment path is supplied.
DATABASE_PATH = Path(
    os.getenv("SRE_DATABASE_PATH") or (BASE_DIR / "incidents.db")
)
CHECKPOINT_DB_PATH = Path(
    os.getenv("SRE_CHECKPOINT_DB_PATH")
    or (BASE_DIR / "remediation_checkpoints.db")
)

# Define the state shared by all remediation workflow nodes.
class RemediationState(TypedDict, total=False):
    # Store the incident identifier.
    incident_id: int

    # Store the accepted investigation report.
    investigation_report: str

    # Store the live incident context returned by FastAPI.
    incident_context: dict[str, Any]

    # Store the proposed remediation action.
    remediation_proposal: dict[str, Any]

    # Store the deterministic safety Critic review of the proposal.
    proposal_critic_review: dict[str, Any]

    # Store the human approval decision.
    approval_decision: dict[str, Any]

    # Store the real execution result returned by FastAPI.
    remediation_result: dict[str, Any]

    # Store recovery verification details.
    verification_result: dict[str, Any]

    # Store the current workflow outcome.
    workflow_status: str

    # Store a user-readable error when a node fails.
    error: Optional[str]


def build_remediation_proposal(context: dict[str, Any], report: str) -> dict[str, Any]:
    # Read alert identity, endpoint, and live health evidence from FastAPI.
    alert_name = str(context.get("alert_name") or "")
    endpoint = str(context.get("endpoint") or "the affected endpoint")
    is_postgres_alert = (
        context.get("is_postgres_alert") is True
        or alert_name.casefold() == "postgresqldown"
    )
    is_orders_http500 = (
        context.get("is_orders_http500") is True
        or (alert_name.casefold() == "applicationhttp500" and endpoint == "/api/orders")
    )
    is_database_recovery_candidate = is_postgres_alert or is_orders_http500
    is_test_error = (
        alert_name.casefold() == "applicationhttp500"
        and endpoint == "/test-error"
    )
    is_api_latency = alert_name.casefold() == "apihighlatency"
    is_simulated_api_latency = is_api_latency and endpoint == "/test-latency"
    postgres_available = context.get("postgres_available")
    alert_status = str(context.get("alert_status") or "").casefold()
    is_high_cpu = alert_name.casefold() == "highcpuusage"

    # This action is eligible for an active owned simulation, or an already-stopped
    # simulation whose same HighCPUUsage alert episode has cleared.
    cpu_load_active = context.get("simulated_cpu_load_active") is True
    cpu_simulation_already_stopped = (
        context.get("cpu_simulation_already_stopped") is True
        and alert_status == "cleared"
    )
    cpu_load_eligible = (
        is_high_cpu
        and context.get("eligible_for_cpu_remediation") is True
        and (cpu_load_active or cpu_simulation_already_stopped)
        and alert_status in {"firing", "cleared"}
    )
    if cpu_load_eligible:
        if cpu_load_active:
            description = "Stop only the application's bounded simulated CPU-load workers."
            reason = (
                "The accepted investigation identifies a HighCPUUsage host alert, "
                "the application's controlled CPU-load simulation is still active, "
                "and the backend confirms this incident is eligible for the fixed stop action."
            )
        else:
            description = "The application's bounded simulated CPU-load workers are already stopped; confirm their stopped state before completing this approved action."
            reason = (
                "The accepted investigation identifies a HighCPUUsage host alert. The alert episode "
                "has cleared and the bounded simulation has already stopped; the approved action "
                "will idempotently confirm that no application-owned CPU workers remain."
            )
        return {
            "action": CPU_LOAD_ACTION,
            "description": description,
            "reason": reason,
            "execution_scope": "The CPU worker threads created by this FastAPI application only",
            "recommended_steps": [
                "After human approval, ensure the application's controlled CPU-load workers are stopped.",
                "Confirm the simulation state is disabled and no CPU worker threads remain.",
                "Verify that Windows Exporter CPU utilization is below the configured 80% threshold.",
                "Confirm that the same HighCPUUsage alert episode is cleared.",
            ],
            "requires_approval": True,
            "execution_supported": True,
        }

    # Real or non-simulated CPU incidents remain diagnostic-only.
    if is_high_cpu:
        return {
            "action": "manual_diagnostic_review",
            "description": "Investigate elevated CPU utilization on the affected Windows host.",
            "reason": (
                "The HighCPUUsage alert is not backed by an active, eligible simulation "
                "owned by this application. Stopping arbitrary host processes is not safe."
            ),
            "execution_scope": "Read-only diagnostics only; no operating-system processes will be terminated.",
            "recommended_steps": [
                "Review the Windows Exporter CPU-utilization metric and its one-minute measurement window.",
                "Use Windows Task Manager or Resource Monitor to identify the processes consuming CPU.",
                "Check Windows Update, antivirus scans, recent deployments, and scheduled workloads.",
                "Do not terminate a process until its role and operational impact are understood.",
            ],
            "requires_approval": True,
            "execution_supported": False,
        }

    # This action is eligible only for the active, controlled API-latency simulation.
    api_latency_eligible = (
        is_simulated_api_latency
        and context.get("eligible_for_api_latency_remediation") is True
        and context.get("simulated_api_latency_active") is True
        and alert_status in {"firing", "cleared"}
    )
    if api_latency_eligible:
        return {
            "action": API_LATENCY_ACTION,
            "description": "Disable the simulated delay on the FastAPI /test-latency endpoint.",
            "reason": (
                "The accepted investigation identifies the controlled API-latency simulation, "
                "the delay is still active, and the matching APIHighLatency alert is firing."
            ),
            "execution_scope": "Persisted simulated /test-latency delay state only",
            "recommended_steps": [
                "Disable the persisted simulated API-latency delay after human approval.",
                "Call /test-latency and confirm it reports no artificial delay.",
                "Wait for the latency alert's five-minute measurement window to clear.",
            ],
            "requires_approval": True,
            "execution_supported": True,
        }

    # Non-eligible latency incidents remain diagnostic-only; never change real services.
    if is_api_latency:
        return {
            "action": "manual_diagnostic_review",
            "description": "Investigate elevated request latency on the affected API endpoint.",
            "reason": (
                "The alert is an API-latency incident, but the dedicated simulation or "
                "approval eligibility checks do not permit an automated state change."
            ),
            "execution_scope": "Read-only diagnostics only; no service changes will be executed.",
            "recommended_steps": [
                "Review the p95 request-duration result and its five-minute measurement window.",
                "Correlate slow requests with application logs and recent deployments.",
                "Check dependency health and request volume for the affected endpoint.",
                "Repeat latency measurements after any manually approved change.",
            ],
            "requires_approval": True,
            "execution_supported": False,
        }

    # The alert may clear when the Prometheus five-minute increase window expires,
    # even though the persisted simulated fault remains active.
    test_error_eligible = (
        is_test_error
        and context.get("eligible_for_test_error_remediation") is True
        and context.get("test_fault_active") is True
        and is_test_error_alert_status_eligible(alert_status)
    )
    if test_error_eligible:
        return {
            "action": TEST_ERROR_ACTION,
            "description": "Disable the simulated FastAPI /test-error fault.",
            "reason": (
                "The accepted investigation identifies the controlled /test-error fault "
                "and confirms that the persisted simulation is still active. The same "
                "ApplicationHTTP500 incident is open; its alert may be firing or may have "
                "cleared after the Prometheus lookback window expired."
            ),
            "execution_scope": "Persisted simulated /test-error fault state only",
            "recommended_steps": [
                "Disable the persisted simulated /test-error fault after human approval.",
                "Request /test-error and confirm it returns HTTP 200 with status=healthy.",
                "Confirm the same alert episode is cleared after recovery; it may already be cleared.",
            ],
            "requires_approval": True,
            "execution_supported": True,
        }

    eligible = (
        context.get("eligible_for_remediation") is True
        and is_database_recovery_candidate
        and endpoint == "/api/orders"
        and postgres_available is False
        and alert_status == "firing"
    )

    # Preserve the old /api/orders recovery path, but require live DB failure.
    # Other application 500s never qualify for a PostgreSQL restart without DB evidence.
    if eligible:
        if is_postgres_alert:
            reason = (
                "A firing PostgreSQLDown alert, completed investigation, and live database "
                "health check confirm that PostgreSQL is unavailable."
            )
        else:
            reason = (
                "ApplicationHTTP500 is affecting the database-backed /api/orders endpoint, "
                "and a live PostgreSQL health check confirms the database is unavailable. "
                "This matches the previously supported PostgreSQL recovery scenario."
            )
        return {
            "action": ALLOWED_ACTION,
            "description": "Restart the PostgreSQL Docker container sre-postgres.",
            "reason": reason,
            "execution_scope": "Docker container sre-postgres only",
            "requires_approval": True,
            "execution_supported": True,
        }

    # A PostgreSQLDown alert with a healthy DB or failed guard remains diagnostic-only.
    if is_postgres_alert:
        if postgres_available is True:
            reason = (
                "The PostgreSQLDown alert is present, but the live database health check "
                "succeeded. Restarting a healthy database is not justified."
            )
            steps = [
                "Compare the alert firing time with the latest PostgreSQL health checks.",
                "Review Prometheus and Alertmanager evaluation and notification history.",
                "Check PostgreSQL container logs for intermittent restarts or connection errors.",
                "Re-run the database health check before considering any recovery action.",
            ]
        else:
            reason = (
                "This is a PostgreSQLDown incident, but one or more eligibility checks did not pass. "
                "Automated restart is therefore withheld."
            )
            steps = [
                "Review the incident state and accepted investigation report.",
                "Confirm the PostgreSQLDown alert is still firing.",
                "Check that the affected endpoint is /api/orders.",
                "Re-run the live PostgreSQL health check before considering a restart.",
            ]
        return {
            "action": "manual_diagnostic_review",
            "description": "Review the PostgreSQLDown alert and its current database health evidence.",
            "reason": reason,
            "execution_scope": "Manual PostgreSQL diagnostics only; no automated changes will be executed.",
            "recommended_steps": steps,
            "requires_approval": True,
            "execution_supported": False,
        }

    # For an ApplicationHTTP500 on /api/orders, distinguish DB failure from app failure.
    if is_orders_http500:
        if postgres_available is True:
            reason = (
                "ApplicationHTTP500 affects /api/orders, but PostgreSQL is healthy. "
                "A database restart is not justified; diagnose the application error instead."
            )
        else:
            reason = (
                "PostgreSQL appears unavailable, but the alert, investigation, or incident "
                "eligibility checks did not all pass. Automated restart is withheld."
            )
        steps = [
            "Review FastAPI logs and request traces for /api/orders around the alert window.",
            "Check the PostgreSQL health probe and database container logs.",
            "Review recent application deployments and configuration changes.",
            "Re-test /api/orders after the underlying service health is restored.",
        ]
    else:
        # The explicit /test-error simulation is an application-only fault.
        reason = (
            "This is an application HTTP 500 incident, not the database-backed /api/orders "
            "recovery scenario. No verified automated application recovery is configured, "
            "so evidence-based diagnostic guidance is provided without executing changes."
        )
        steps = [
            "Review application logs for the alert time window.",
            "Reproduce the failing request and capture the response and trace details.",
            "Check recent deployments or configuration changes affecting the endpoint.",
            "Confirm application and database health before considering recovery.",
        ]

    return {
        "action": "manual_diagnostic_review",
        "description": f"Perform a manual diagnostic review of {endpoint} using the investigation evidence.",
        "reason": reason,
        "execution_scope": "Manual diagnostic steps only; no automated changes will be executed.",
        "recommended_steps": steps,
        "requires_approval": True,
        "execution_supported": False,
    }


# Fetch current evidence and create the proposed action.
def propose_remediation(state: RemediationState) -> dict[str, Any]:
    # Require a completed investigation report.
    report = str(state.get("investigation_report") or "").strip()
    if not report:
        raise ValueError("Investigation report is missing")

    # Retrieve live incident classification and PostgreSQL health from FastAPI.
    response = requests.get(
        f"{FASTAPI_URL}/internal/remediation/context/{state['incident_id']}",
        headers=FASTAPI_HEADERS,
        timeout=15,
    )
    response.raise_for_status()
    context = response.json()
    if not isinstance(context, dict):
        raise ValueError("Remediation context endpoint returned an invalid response")

    # Build only a known action from the backend's verified context.
    proposal = build_remediation_proposal(context, report)
    return {
        "incident_context": context,
        "remediation_proposal": proposal,
        "workflow_status": "Awaiting Approval",
        "error": None,
    }


# Apply a deterministic safety Critic before any proposal reaches human approval.
def critic_validate_proposal(state: RemediationState) -> dict[str, Any]:
    proposal = dict(state.get("remediation_proposal") or {})
    context = state.get("incident_context") or {}
    action = proposal.get("action")
    reason = ""

    if proposal.get("requires_approval") is not True:
        raise ValueError("Remediation Critic rejected a proposal without human approval")

    if proposal.get("execution_supported") is True:
        if action == CPU_LOAD_ACTION:
            cpu_alert_status = str(context.get("alert_status") or "").casefold()
            cpu_simulation_active = context.get("simulated_cpu_load_active") is True
            cpu_simulation_already_stopped = (
                context.get("cpu_simulation_already_stopped") is True
                and cpu_alert_status == "cleared"
            )
            valid = (
                context.get("is_high_cpu_alert") is True
                and context.get("alert_name", "").casefold() == "highcpuusage"
                and context.get("eligible_for_cpu_remediation") is True
                and (cpu_simulation_active or cpu_simulation_already_stopped)
                and cpu_alert_status in {"firing", "cleared"}
                and bool(str(context.get("endpoint") or "").strip())
            )
            reason = (
                "Accepted: the fixed action is restricted to this application's own CPU workers "
                "and the HighCPUUsage incident is eligible. If the bounded workload already "
                "stopped naturally, the action is idempotent and recovery verification is still required."
            )
        elif action == API_LATENCY_ACTION:
            valid = (
                context.get("is_api_latency_alert") is True
                and context.get("endpoint") == "/test-latency"
                and context.get("alert_name", "").casefold() == "apihighlatency"
                and context.get("eligible_for_api_latency_remediation") is True
                and context.get("simulated_api_latency_active") is True
                and str(context.get("alert_status") or "").casefold() in {"firing", "cleared"}
            )
            reason = (
                "Accepted: the action is restricted to the active simulated /test-latency "
                "delay and is backed by a matching firing APIHighLatency alert."
            )
        elif action == TEST_ERROR_ACTION:
            valid = (
                context.get("is_test_error") is True
                and context.get("endpoint") == "/test-error"
                and context.get("alert_name", "").casefold() == "applicationhttp500"
                and context.get("eligible_for_test_error_remediation") is True
                and context.get("test_fault_active") is True
                and is_test_error_alert_status_eligible(context.get("alert_status"))
            )
            reason = (
                "Accepted: the action is restricted to the active simulated /test-error "
                "fault and the same open incident, whether its alert is still firing or "
                "has cleared after the Prometheus lookback window expired."
            )
        elif action == ALLOWED_ACTION:
            valid = (
                context.get("eligible_for_remediation") is True
                and context.get("endpoint") == "/api/orders"
                and context.get("postgres_available") is False
                and str(context.get("alert_status") or "").casefold() == "firing"
                and (context.get("is_postgres_alert") is True or context.get("is_orders_http500") is True)
            )
            reason = (
                "Accepted: the existing fixed PostgreSQL restart action is eligible only "
                "for a firing, database-backed /api/orders incident with PostgreSQL unavailable."
            )
        else:
            valid = False
            reason = "Rejected: the executable action is not in the reviewed allowlist."

        if not valid:
            raise ValueError(f"Remediation Critic rejected the executable proposal: {reason}")
        decision = "accept"
    elif action == "manual_diagnostic_review" and proposal.get("execution_supported") is False:
        decision = "accept_with_limitations"
        reason = "Accepted with limitations: the proposal contains diagnostic guidance only and cannot execute an automated action."
    else:
        raise ValueError("Remediation Critic rejected an invalid or unsupported proposal shape")

    review = {
        "reviewer": "Remediation Safety Critic",
        "decision": decision,
        "reason": reason,
        "execution_action": action if decision == "accept" else None,
    }
    proposal["critic_review"] = review
    return {
        "remediation_proposal": proposal,
        "proposal_critic_review": review,
        "workflow_status": "Awaiting Approval",
        "error": None,
    }


# Route only Critic-accepted proposals to an explicit human approval checkpoint.
def route_after_proposal(state: RemediationState) -> str:
    proposal = state.get("remediation_proposal") or {}
    review = state.get("proposal_critic_review") or {}
    if (
        review.get("decision") in {"accept", "accept_with_limitations"}
        and proposal.get("requires_approval") is True
    ):
        return "request_human_approval"
    return END


# Pause until a human explicitly approves or rejects the proposal.
def request_human_approval(state: RemediationState) -> dict[str, Any]:
    # Send only the incident and proposed action to the interrupt payload.
    decision = interrupt({
        "incident_id": state["incident_id"],
        "proposal": state["remediation_proposal"],
        "allowed_decisions": ["approve", "reject"],
    })

    # Reject malformed or unsupported decisions.
    if not isinstance(decision, dict):
        raise ValueError("Invalid approval response")
    selected = decision.get("decision")
    if selected not in {"approve", "reject"}:
        raise ValueError("Invalid approval decision")

    # Mark manual approvals separately from executable approvals.
    proposal = state.get("remediation_proposal") or {}
    if selected == "reject":
        status = "Rejected"
    elif (
        proposal.get("execution_supported") is True
        and proposal.get("action") in ALLOWED_ACTIONS
        and proposal.get("requires_approval") is True
    ):
        status = "Approved"
    else:
        status = "Approved Manual Action"

    return {
        "approval_decision": decision,
        "workflow_status": status,
    }


# Route only the allowlisted executable action to the execution node.
def route_after_approval(state: RemediationState) -> str:
    decision = (state.get("approval_decision") or {}).get("decision")
    proposal = state.get("remediation_proposal") or {}
    if decision == "approve":
        if (
            proposal.get("action") in ALLOWED_ACTIONS
            and proposal.get("execution_supported") is True
            and proposal.get("requires_approval") is True
        ):
            return "execute_remediation"
        return END
    return END


# Execute only the action that was approved and stored in the proposal.
def execute_remediation(state: RemediationState) -> dict[str, Any]:
    # Require explicit human approval.
    if (state.get("approval_decision") or {}).get("decision") != "approve":
        raise PermissionError("Human approval is required")

    # Validate all action attributes before calling the matching guarded endpoint.
    proposal = state.get("remediation_proposal") or {}
    action = proposal.get("action")
    if (
        action not in ALLOWED_ACTIONS
        or proposal.get("execution_supported") is not True
        or proposal.get("requires_approval") is not True
    ):
        raise ValueError("The approved proposal is not an executable allowlisted action")

    # Dispatch only fixed action identifiers; never execute model-generated commands.
    if action == ALLOWED_ACTION:
        endpoint = "/internal/remediation/restart-postgres"
        timeout = 60
    elif action == TEST_ERROR_ACTION:
        endpoint = "/internal/remediation/disable-test-fault"
        timeout = 15
    elif action == API_LATENCY_ACTION:
        endpoint = "/internal/remediation/disable-simulated-latency"
        timeout = 15
    elif action == CPU_LOAD_ACTION:
        endpoint = "/internal/remediation/stop-simulated-cpu-load"
        timeout = 20
    else:
        raise ValueError("No execution route exists for this remediation action")

    response = requests.post(
        f"{FASTAPI_URL}{endpoint}",
        json={
            "incident_id": state["incident_id"],
            "approved_action": action,
        },
        headers=FASTAPI_HEADERS,
        timeout=timeout,
    )
    response.raise_for_status()
    execution_result = response.json()

    # Require confirmation that the backend actually executed the approved action.
    if execution_result.get("execution_status") != "Executed":
        raise RuntimeError(f"Backend did not confirm execution of {action}")

    return {
        "remediation_result": execution_result,
        "workflow_status": "Remediation Executed",
        "error": None,
    }


# Verify that the approved /test-error remediation restored the simulated endpoint.
def verify_test_error_recovery(state: RemediationState) -> dict[str, Any]:
    # Retry a read-only request; do not disable the fault from the verifier.
    max_attempts = 8
    retry_interval = 2
    endpoint_ok = False
    endpoint_detail = None
    attempts_used = 0

    for attempt in range(1, max_attempts + 1):
        attempts_used = attempt
        try:
            response = requests.get(
                f"{FASTAPI_URL}/test-error",
                headers=FASTAPI_HEADERS,
                timeout=5,
            )
            endpoint_detail = response.text[:500]
            if response.status_code == 200:
                payload = response.json()
                endpoint_ok = (
                    isinstance(payload, dict)
                    and payload.get("status") == "healthy"
                )
        except (requests.RequestException, ValueError, TypeError) as error:
            endpoint_detail = str(error)[:500]
            endpoint_ok = False

        if endpoint_ok:
            break
        if attempt < max_attempts:
            time.sleep(retry_interval)

    verification_result = {
        "endpoint": "/test-error",
        "endpoint_health": "Healthy" if endpoint_ok else "Failed",
        "verified": endpoint_ok,
        "attempts": attempts_used,
        "response_detail": endpoint_detail,
    }

    # Persist endpoint verification before requesting lifecycle resolution.
    with sqlite3.connect(DATABASE_PATH, timeout=15) as connection:
        connection.execute("""
            UPDATE incidents
            SET verification_status = ?, updated_at = ?
            WHERE incident_id = ?
        """, (
            "Verified" if endpoint_ok else "Failed",
            datetime.now(timezone.utc).isoformat(),
            state["incident_id"],
        ))

        if not endpoint_ok:
            connection.execute("""
                INSERT INTO incident_events (
                    incident_id, event_type, description, actor, metadata, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                state["incident_id"],
                "Recovery Verification Failed",
                f"The /test-error endpoint did not return its healthy response after {attempts_used} attempts.",
                "Verification Agent",
                json.dumps(verification_result),
                datetime.now(timezone.utc).isoformat(),
            ))

    if not endpoint_ok:
        return {
            "verification_result": verification_result,
            "workflow_status": "Recovery Verification Failed",
            "error": "The simulated /test-error recovery could not be verified.",
        }

    # FastAPI independently checks the same Alertmanager episode before resolving.
    response = requests.post(
        f"{FASTAPI_URL}/incidents/{state['incident_id']}/resolve",
        headers=FASTAPI_HEADERS,
        timeout=15,
    )
    response.raise_for_status()
    resolution_payload = response.json() if response.content else {}
    incident_status = resolution_payload.get("incident_status", "Open")
    alert_status = resolution_payload.get("alert_status", "Unknown")
    verification_result["incident_status"] = incident_status
    verification_result["alert_status"] = alert_status

    workflow_status = (
        "Resolved"
        if incident_status == "Resolved" and alert_status == "Cleared"
        else "Recovery Verified - Awaiting Alert Clear"
    )
    return {
        "verification_result": verification_result,
        "workflow_status": workflow_status,
        "error": None,
    }


def verify_api_latency_recovery(state: RemediationState) -> dict[str, Any]:
    # Verify the controlled endpoint repeatedly without re-enabling the artificial delay.
    max_attempts = 5
    retry_interval = 1
    endpoint_ok = False
    endpoint_detail = None
    observed_durations = []
    attempts_used = 0

    for attempt in range(1, max_attempts + 1):
        attempts_used = attempt
        try:
            started_at = time.perf_counter()
            response = requests.get(
                f"{FASTAPI_URL}/test-latency",
                headers=FASTAPI_HEADERS,
                timeout=5,
            )
            elapsed_seconds = time.perf_counter() - started_at
            observed_durations.append(round(elapsed_seconds, 4))
            endpoint_detail = response.text[:500]
            if response.status_code == 200:
                payload = response.json()
                endpoint_ok = (
                    isinstance(payload, dict)
                    and payload.get("status") == "healthy"
                    and payload.get("simulated_latency_active") is False
                    and payload.get("applied_delay_seconds") == 0.0
                )
        except (requests.RequestException, ValueError, TypeError) as error:
            endpoint_detail = str(error)[:500]
            endpoint_ok = False

        if endpoint_ok:
            break
        if attempt < max_attempts:
            time.sleep(retry_interval)

    verification_result = {
        "endpoint": "/test-latency",
        "endpoint_health": "Healthy" if endpoint_ok else "Failed",
        "verified": endpoint_ok,
        "attempts": attempts_used,
        "observed_response_seconds": observed_durations,
        "response_detail": endpoint_detail,
    }

    # Persist verification status before asking FastAPI to reconcile alert clearance.
    with sqlite3.connect(DATABASE_PATH, timeout=15) as connection:
        connection.execute(
            "UPDATE incidents SET verification_status = ?, updated_at = ? WHERE incident_id = ?",
            (
                "Verified" if endpoint_ok else "Failed",
                datetime.now(timezone.utc).isoformat(),
                state["incident_id"],
            ),
        )
        if not endpoint_ok:
            connection.execute("""
                INSERT INTO incident_events (
                    incident_id, event_type, description, actor, metadata, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                state["incident_id"],
                "Recovery Verification Failed",
                f"The /test-latency endpoint still reported artificial delay after {attempts_used} attempts.",
                "Verification Agent",
                json.dumps(verification_result),
                datetime.now(timezone.utc).isoformat(),
            ))

    if not endpoint_ok:
        return {
            "verification_result": verification_result,
            "workflow_status": "Recovery Verification Failed",
            "error": "The simulated API-latency recovery could not be verified.",
        }

    # The backend resolves the incident only after the matching alert is cleared too.
    response = requests.post(
        f"{FASTAPI_URL}/incidents/{state['incident_id']}/resolve",
        headers=FASTAPI_HEADERS,
        timeout=15,
    )
    response.raise_for_status()
    resolution_payload = response.json() if response.content else {}
    incident_status = resolution_payload.get("incident_status", "Open")
    alert_status = resolution_payload.get("alert_status", "Unknown")
    verification_result["incident_status"] = incident_status
    verification_result["alert_status"] = alert_status

    workflow_status = (
        "Resolved"
        if incident_status == "Resolved" and alert_status == "Cleared"
        else "Recovery Verified - Awaiting Alert Clear"
    )
    return {
        "verification_result": verification_result,
        "workflow_status": workflow_status,
        "error": None,
    }


# Verify the owned CPU simulation stopped and real Windows host CPU recovered.
def verify_cpu_recovery(state: RemediationState) -> dict[str, Any]:
    # Read the host identity captured from the HighCPUUsage alert.
    context = state.get("incident_context") or {}
    host_instance = str(context.get("endpoint") or "").strip()
    if not host_instance:
        response = requests.get(
            f"{FASTAPI_URL}/internal/remediation/context/{state['incident_id']}",
            headers=FASTAPI_HEADERS,
            timeout=10,
        )
        response.raise_for_status()
        context = response.json()
        host_instance = str(context.get("endpoint") or "").strip()

    # Build the same CPU expression used by the HighCPUUsage alert rule.
    quoted_instance = json.dumps(host_instance)
    cpu_query = (
        "sum by (instance) ("
        "clamp_max("
        "rate(windows_cpu_processor_utility_total{"
        f'job="windows-exporter", instance={quoted_instance}'
        "}[1m]) / "
        "rate(windows_cpu_processor_rtc_total{"
        f'job="windows-exporter", instance={quoted_instance}'
        "}[1m]), 100)) / "
        "count by (instance) ("
        "windows_cpu_processor_utility_total{"
        f'job="windows-exporter", instance={quoted_instance}'
        "})"
    )

    # Allow the host metric's one-minute rate window to reflect the stopped workload.
    max_attempts = 16
    retry_interval = 5
    cpu_recovered = False
    cpu_percent = None
    simulation_inactive = False
    query_error = None
    attempts_used = 0

    for attempt in range(1, max_attempts + 1):
        attempts_used = attempt
        try:
            context_response = requests.get(
                f"{FASTAPI_URL}/internal/remediation/context/{state['incident_id']}",
                headers=FASTAPI_HEADERS,
                timeout=10,
            )
            context_response.raise_for_status()
            live_context = context_response.json()
            simulation_inactive = live_context.get("simulated_cpu_load_active") is False

            metrics_response = requests.get(
                PROMETHEUS_URL,
                params={"query": cpu_query},
                timeout=10,
            )
            metrics_response.raise_for_status()
            metrics_payload = metrics_response.json()
            if metrics_payload.get("status") != "success":
                raise RuntimeError("Prometheus did not return a successful CPU query")

            series = metrics_payload.get("data", {}).get("result", [])
            if series:
                cpu_percent = float(series[0]["value"][1])
            else:
                cpu_percent = None
                query_error = "Prometheus returned no CPU utilization series for the Windows Exporter instance."

            # Both the owned simulation and the measured host utilization must recover.
            cpu_recovered = (
                simulation_inactive
                and cpu_percent is not None
                and cpu_percent < 80.0
            )
            if cpu_recovered:
                break
        except (requests.RequestException, ValueError, KeyError, TypeError, RuntimeError) as error:
            query_error = str(error)[:500]
            cpu_recovered = False

        if attempt < max_attempts:
            time.sleep(retry_interval)

    # Record the exact recovery evidence before lifecycle resolution.
    verification_result = {
        "host_instance": host_instance,
        "simulated_cpu_load_active": not simulation_inactive,
        "cpu_utilization_percent": cpu_percent,
        "cpu_threshold_percent": 80.0,
        "verified": cpu_recovered,
        "attempts": attempts_used,
        "query": cpu_query,
        "query_error": query_error,
    }

    with sqlite3.connect(DATABASE_PATH, timeout=15) as connection:
        connection.execute(
            "UPDATE incidents SET verification_status = ?, updated_at = ? WHERE incident_id = ?",
            (
                "Verified" if cpu_recovered else "Failed",
                datetime.now(timezone.utc).isoformat(),
                state["incident_id"],
            ),
        )
        if not cpu_recovered:
            connection.execute("""
                INSERT INTO incident_events (
                    incident_id, event_type, description, actor, metadata, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                state["incident_id"],
                "Recovery Verification Failed",
                "The controlled CPU-load simulation stopped, but Windows Exporter CPU utilization was not verified below 80% within the bounded retry window.",
                "Verification Agent",
                json.dumps(verification_result),
                datetime.now(timezone.utc).isoformat(),
            ))

    if not cpu_recovered:
        return {
            "verification_result": verification_result,
            "workflow_status": "Recovery Verification Failed",
            "error": "CPU recovery was not verified below the configured 80% threshold.",
        }

    # Ask FastAPI to resolve only after its Alertmanager reconciliation sees the same episode cleared.
    response = requests.post(
        f"{FASTAPI_URL}/incidents/{state['incident_id']}/resolve",
        headers=FASTAPI_HEADERS,
        timeout=15,
    )
    response.raise_for_status()
    resolution_payload = response.json() if response.content else {}
    incident_status = resolution_payload.get("incident_status", "Open")
    alert_status = resolution_payload.get("alert_status", "Unknown")
    verification_result["incident_status"] = incident_status
    verification_result["alert_status"] = alert_status

    workflow_status = (
        "Resolved"
        if incident_status == "Resolved" and str(alert_status).casefold() == "cleared"
        else "Recovery Verified - Awaiting Alert Clear"
    )
    return {
        "verification_result": verification_result,
        "workflow_status": workflow_status,
        "error": None,
    }


# Verify PostgreSQL and the PostgreSQL-backed orders API after recovery.
def verify_recovery(state: RemediationState) -> dict[str, Any]:
    # Use the specific endpoint verifier for the controlled simulated HTTP 500 action.
    proposal = state.get("remediation_proposal") or {}
    if proposal.get("action") == TEST_ERROR_ACTION:
        return verify_test_error_recovery(state)
    if proposal.get("action") == API_LATENCY_ACTION:
        return verify_api_latency_recovery(state)
    if proposal.get("action") == CPU_LOAD_ACTION:
        return verify_cpu_recovery(state)

    # Keep the established PostgreSQL verification path unchanged.
    max_attempts = 8
    retry_interval = 3
    health_ok = False
    orders_ok = False
    health_detail = None
    orders_detail = None
    attempts_used = 0

    # Retry both checks while PostgreSQL is starting.
    for attempt in range(1, max_attempts + 1):
        attempts_used = attempt
        health_ok = False
        orders_ok = False

        # Check FastAPI and PostgreSQL connectivity.
        try:
            health = requests.get(f"{FASTAPI_URL}/health", timeout=4)
            health_detail = health.text[:500]
            if health.status_code == 200:
                payload = health.json()
                health_ok = (
                    payload.get("status") == "ok"
                    and payload.get("postgres") == "connected"
                )
        except requests.RequestException as error:
            health_detail = str(error)[:500]

        # Check the actual database-backed endpoint.
        try:
            orders = requests.get(
                f"{FASTAPI_URL}/api/orders",
                headers=FASTAPI_HEADERS,
                timeout=6,
            )
            orders_detail = orders.text[:500]
            orders_ok = orders.status_code == 200
        except requests.RequestException as error:
            orders_detail = str(error)[:500]

        # Stop once both service-level checks succeed.
        if health_ok and orders_ok:
            break
        if attempt < max_attempts:
            time.sleep(retry_interval)

    # Persist the verification result before any incident resolution request.
    verified = health_ok and orders_ok
    verification_result = {
        "health_check": "Healthy" if health_ok else "Failed",
        "orders_api": "Healthy" if orders_ok else "Failed",
        "verified": verified,
        "attempts": attempts_used,
        "health_detail": health_detail,
        "orders_detail": orders_detail,
    }

    with sqlite3.connect(DATABASE_PATH, timeout=15) as connection:
        connection.execute("""
            UPDATE incidents
            SET verification_status = ?,
                updated_at = ?
            WHERE incident_id = ?
        """, (
            "Verified" if verified else "Failed",
            datetime.now(timezone.utc).isoformat(),
            state["incident_id"],
        ))

        # Record verification failure in the incident timeline.
        if not verified:
            connection.execute("""
                INSERT INTO incident_events (
                    incident_id, event_type, description, actor, metadata, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                state["incident_id"],
                "Recovery Verification Failed",
                f"Recovery verification failed after {attempts_used} attempts.",
                "Verification Agent",
                json.dumps(verification_result),
                datetime.now(timezone.utc).isoformat(),
            ))

    if verified:
        # Resolve only through the backend's independent execution/verification guard.
        response = requests.post(
            f"{FASTAPI_URL}/incidents/{state['incident_id']}/resolve",
            headers=FASTAPI_HEADERS,
            timeout=15,
        )
        response.raise_for_status()
        # Use the backend's authoritative lifecycle state; recovery verification alone
        # does not mean the monitoring alert episode has already cleared.
        resolution_payload = response.json() if response.content else {}
        backend_incident_status = resolution_payload.get("incident_status", "Open")
        backend_alert_status = resolution_payload.get("alert_status", "Unknown")
        verification_result["incident_status"] = backend_incident_status
        verification_result["alert_status"] = backend_alert_status

        if backend_incident_status == "Resolved" and backend_alert_status == "Cleared":
            workflow_status = "Resolved"
        else:
            workflow_status = "Recovery Verified - Awaiting Alert Clear"

        return {
            "verification_result": verification_result,
            "workflow_status": workflow_status,
            "error": None,
        }

    # Keep the incident open and make verification retryable without restarting again.
    return {
        "verification_result": verification_result,
        "workflow_status": "Recovery Verification Failed",
        "error": "PostgreSQL recovery could not be verified after bounded retries.",
    }


# Build the approval-gated remediation graph.
builder = StateGraph(RemediationState)
builder.add_node("propose_remediation", propose_remediation)
builder.add_node("critic_validate_proposal", critic_validate_proposal)
builder.add_node("request_human_approval", request_human_approval)
builder.add_node("execute_remediation", execute_remediation)
builder.add_node("verify_recovery", verify_recovery)
builder.add_edge(START, "propose_remediation")
builder.add_edge("propose_remediation", "critic_validate_proposal")
builder.add_conditional_edges(
    "critic_validate_proposal",
    route_after_proposal,
    {"request_human_approval": "request_human_approval", END: END},
)
builder.add_conditional_edges(
    "request_human_approval",
    route_after_approval,
    {"execute_remediation": "execute_remediation", END: END},
)
builder.add_edge("execute_remediation", "verify_recovery")
builder.add_edge("verify_recovery", END)

# Keep one persistent SQLite-backed checkpointer for all incident threads.
checkpoint_connection = sqlite3.connect(
    CHECKPOINT_DB_PATH,
    check_same_thread=False,
    timeout=30,
)
checkpoint_connection.execute("PRAGMA journal_mode=WAL")
checkpointer = SqliteSaver(checkpoint_connection)
checkpointer.setup()
remediation_graph = builder.compile(checkpointer=checkpointer)


# Create a checkpoint configuration unique to one remediation attempt.
def get_config(incident_id: int, checkpoint_id: Optional[str] = None) -> dict[str, Any]:
    # Use the legacy thread format only for incidents created by older code.
    thread_id = (
        f"incident-{incident_id}"
        if not checkpoint_id
        else f"incident-{incident_id}-remediation-{checkpoint_id}"
    )
    return {"configurable": {"thread_id": thread_id}}


# Start one new proposal run using a fresh, isolated checkpoint.
def start_remediation(
    incident_id: int,
    investigation_report: str,
    checkpoint_id: Optional[str] = None,
) -> dict[str, Any]:
    # Generate a checkpoint token when a caller does not provide one.
    checkpoint_id = checkpoint_id or uuid.uuid4().hex
    config = get_config(incident_id, checkpoint_id)

    # Refuse to overwrite an existing checkpoint thread.
    existing_snapshot = remediation_graph.get_state(config)
    if existing_snapshot.values or existing_snapshot.next:
        raise RuntimeError("The remediation checkpoint already exists; create a new attempt")

    # Invoke the graph; execution pauses at request_human_approval.
    remediation_graph.invoke(
        {
            "incident_id": incident_id,
            "investigation_report": investigation_report,
        },
        config=config,
    )
    snapshot = remediation_graph.get_state(config)
    state = dict(snapshot.values or {})
    state["checkpoint_id"] = checkpoint_id
    return state


# Resume an approval decision or safely retry a failed workflow stage.
def resume_remediation(
    incident_id: int,
    decision: str,
    checkpoint_id: Optional[str] = None,
) -> dict[str, Any]:
    # Validate the human decision.
    if decision not in {"approve", "reject"}:
        raise ValueError("Decision must be approve or reject")

    config = get_config(incident_id, checkpoint_id)
    snapshot = remediation_graph.get_state(config)
    saved_state = dict(snapshot.values or {})
    if not saved_state:
        raise RuntimeError(f"No saved remediation checkpoint for incident {incident_id}")

    # Do not allow a later request to reverse a recorded human decision.
    saved_decision = (saved_state.get("approval_decision") or {}).get("decision")
    if saved_decision and saved_decision != decision:
        raise ValueError(f"Workflow already recorded decision: {saved_decision}")

    pending_nodes = tuple(snapshot.next or ())

    # A completed workflow can be returned without repeating an operation.
    if not pending_nodes:
        remediation_result = saved_state.get("remediation_result") or {}
        if (
            saved_decision == "approve"
            and saved_state.get("workflow_status") == "Recovery Verification Failed"
            and remediation_result.get("execution_status") == "Executed"
        ):
            # Resume from verification only; never execute the Docker restart twice.
            retry_config = remediation_graph.update_state(
                config,
                {"workflow_status": "Verifying Recovery", "error": None},
                as_node="execute_remediation",
            )
            remediation_graph.invoke(None, config=retry_config)
            return dict(remediation_graph.get_state(config).values or {})

        if saved_decision != decision:
            raise RuntimeError("Workflow has completed without the requested decision")
        return saved_state

    # Resume the approval interrupt when it is still pending.
    if "request_human_approval" in pending_nodes:
        remediation_graph.invoke(
            Command(resume={"decision": decision}),
            config=config,
        )
    else:
        # Continue the pending failed node using its saved approved state.
        remediation_graph.invoke(None, config=config)

    return dict(remediation_graph.get_state(config).values or {})
