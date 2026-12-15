# Import requests to communicate with FastAPI and Prometheus.
import os
import requests
import json
from pathlib import Path
from dotenv import load_dotenv

# Load local dashboard and API configuration.
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
SRE_API_TOKEN = os.getenv("SRE_API_TOKEN", "").strip()
API_SESSION = requests.Session()
if SRE_API_TOKEN:
    API_SESSION.headers.update({"Authorization": f"Bearer {SRE_API_TOKEN}"})

# Import time to create a gap between test requests.
import time

# Import Streamlit to build the dashboard.
import streamlit as st

# Configure the dashboard page before creating any Streamlit elements.
st.set_page_config(
    page_title="Autonomous SRE Incident Commander",
    page_icon="🛠️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Require the same local API token used by the FastAPI service.
if not SRE_API_TOKEN:
    st.error("SRE_API_TOKEN is missing. Add it to the local .env file and restart the dashboard.")
    st.stop()

# Define the URLs of the local services.
FASTAPI_URL = "http://127.0.0.1:8000"

PROMETHEUS_URL = "http://localhost:9090"

# Apply lightweight styling without adding external dependencies.
st.markdown(
    """
    <style>
    .block-container {
        max-width: 1500px;
        padding-top: 1.8rem;
        padding-bottom: 2.5rem;
    }
    [data-testid="stMetric"] {
        background: var(--secondary-background-color);
        border: 1px solid rgba(128, 128, 128, 0.22);
        border-radius: 12px;
        padding: 13px 16px;
    }
    [data-testid="stExpander"] {
        border: 1px solid rgba(128, 128, 128, 0.25);
        border-radius: 12px;
        overflow: hidden;
    }
    .stButton > button {
        border-radius: 9px;
        font-weight: 600;
        min-height: 2.6rem;
    }
    [data-testid="stTabs"] button {
        font-weight: 600;
    }
    .dashboard-eyebrow {
        color: #6c9bd2;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.12em;
        text-transform: uppercase;
        margin-bottom: 0.2rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Display the dashboard heading.
st.markdown(
    '<div class="dashboard-eyebrow">Production reliability workspace</div>',
    unsafe_allow_html=True,
)

st.title("Autonomous SRE Incident Commander")

st.caption(
    "Monitor infrastructure, investigate incidents, and manage "
    "approval-gated recovery from one workspace."
)

# Provide a controlled way to generate a test incident.
st.divider()

simulation_col, simulation_button_col = st.columns([3, 1])

with simulation_col:
    st.subheader("Incident Simulation")
    st.caption(
        "Generate two controlled HTTP 500 responses to exercise "
        "Prometheus alerting and the investigation workflow."
    )
with simulation_button_col:
    st.write("")
    simulate_incident = st.button(
        "Simulate Incident",
        key="simulate_incident",
        type="primary",
        use_container_width=True,
    )

# Trigger the test incident only after an explicit user action.
if simulate_incident:
    try:
        with st.spinner("Generating controlled test errors..."):

            # Enable the persisted simulated fault.
            enable_response = API_SESSION.post(
                f"{FASTAPI_URL}/internal/simulated-fault/enable",
                timeout=120,
            )
            enable_response.raise_for_status()

            # Confirm that the simulated fault is active.
            if enable_response.json().get("test_fault_active") is not True:
                st.error("Could not enable the simulated test fault.")
                st.stop()

            # Generate the first HTTP 500 response.
            first_response = API_SESSION.get(
                f"{FASTAPI_URL}/test-error",
                timeout=5,
            )
            if first_response.status_code != 500:
                st.error("The first test error was not generated.")
                st.stop()

            # Allow Prometheus time to scrape the first counter update.
            time.sleep(7)

            # Generate the second HTTP 500 response.
            second_response = API_SESSION.get(
                f"{FASTAPI_URL}/test-error",
                timeout=5,
            )
            if second_response.status_code == 500:
                st.success(
                    "Test errors generated. Waiting for Alertmanager "
                    "and the AI investigation workflow..."
                )
                st.info(
                    "Incident history refreshes automatically. "
                    "Allow a short delay for alert delivery and investigation."
                )
            else:
                st.error("The second test error was not generated.")

            # Keep the fault active so the remediation proposal and approval remain meaningful.
            st.info(
                "The simulated /test-error fault remains active. It will be disabled only "
                "after you approve the remediation proposal."
            )
    except requests.RequestException as error:

        # Show connection errors without stopping the dashboard.
        st.error(f"Could not trigger the test incident: {error}")

# Display live health and telemetry from the infrastructure.
st.divider()

st.subheader("Infrastructure Monitoring")

st.caption("Service health and HTTP error telemetry · refreshes every 30 seconds")

# Refresh infrastructure monitoring independently of the incident history.
@st.fragment(run_every="30s")

def live_monitoring():

    # Arrange the three monitoring values in one row.
    col1, col2, col3 = st.columns(3)

    # Check FastAPI health.
    try:
        response = API_SESSION.get(
            f"{FASTAPI_URL}/health",
            timeout=10,
        )
        app_status = "Healthy" if response.status_code == 200 else "Unhealthy"
    except requests.RequestException:
        app_status = "Disconnected"

    # Check Prometheus health.
    try:
        response = requests.get(
            f"{PROMETHEUS_URL}/-/healthy",
            timeout=3,
        )
        prometheus_status = (
            "Healthy" if response.status_code == 200 else "Unhealthy"
        )
    except requests.RequestException:
        prometheus_status = "Disconnected"

    # Query the estimated HTTP 500 increase over the last five minutes.
    try:
        response = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={
                "query": 'sum(increase(http_requests_total{status="500"}[5m]))'
            },
            timeout=3,
        )
        response.raise_for_status()

        # Validate the Prometheus response before reading its samples.
        metric_payload = response.json()
        if metric_payload.get("status") != "success":
            raise ValueError("Prometheus did not return a successful query.")
        metric_results = metric_payload["data"]["result"]
        error_count = (
            float(metric_results[0]["value"][1])
            if metric_results
            else 0.0
        )
    except (
        requests.RequestException,
        KeyError,
        ValueError,
        IndexError,
        TypeError,
    ):
        error_count = None

    # Display infrastructure status.
    with col1:
        st.metric("FastAPI", app_status)
    with col2:
        st.metric("Prometheus", prometheus_status)
    with col3:
        st.metric(
            "HTTP 500 Errors · 5 min",
            f"{error_count:.2f}" if error_count is not None else "Unavailable",
        )

# Start the live monitoring section.
live_monitoring()

# Display incident history and lifecycle controls.
st.divider()

st.subheader("Incident Management")

st.caption(
    "Review investigation results, follow the incident timeline, "
    "and approve or reject proposed remediation."
)

# Display the chronological timeline for one incident.
def display_incident_timeline(incident_id):
    try:

        # Retrieve timeline events from the FastAPI endpoint.
        response = API_SESSION.get(
            f"{FASTAPI_URL}/incidents/{incident_id}/events",
            timeout=5,
        )
        response.raise_for_status()

        # Extract the events returned by the backend.
        events = response.json().get("events", [])
        if not events:
            st.info("No timeline events have been recorded for this incident.")
            return

        # Display the events in the chronological order returned by FastAPI.
        for event in events:
            event_type = event.get("event_type", "Unknown Event")
            description = event.get("description", "")
            actor = event.get("actor", "Unknown")
            timestamp = event.get("timestamp", "Timestamp unavailable")
            with st.container():
                st.markdown(f"**{event_type}**")
                st.caption(f"{timestamp} · {actor}")
                if description:
                    st.write(description)
            st.divider()
    except requests.RequestException as error:
        st.warning(f"Could not retrieve the incident timeline: {error}")
    except (ValueError, KeyError, TypeError) as error:
        st.warning(f"The timeline response was invalid: {error}")

# Send an approval decision to the existing remediation workflow.
def submit_remediation_decision(incident_id, decision, timeout=60):
    response = API_SESSION.post(
        f"{FASTAPI_URL}/incidents/{incident_id}/remediation/decision",
        params={"decision": decision},
        timeout=timeout,
    )
    response.raise_for_status()
    return response

# Refresh incident history every 15 seconds.
@st.fragment(run_every="15s")

def incident_management():
    try:

        # Retrieve the persistent incident history from FastAPI.
        response = API_SESSION.get(f"{FASTAPI_URL}/incidents", timeout=5)
        response.raise_for_status()

        # Validate and extract the incident records.
        data = response.json()
        if not isinstance(data, dict):
            st.error("Invalid incidents API response.")
            return
        incidents = data.get("incidents", [])
        if not isinstance(incidents, list):
            st.error("Incident history returned an invalid format.")
            return

        # Sort incidents newest-first when IDs are numeric.
        incidents = sorted(
            incidents,
            key=lambda item: int(item.get("incident_id", 0) or 0),
            reverse=True,
        )

        # Calculate the dashboard metrics.
        total_incidents = len(incidents)
        active_incidents = sum(
            incident.get("incident_status", "Open") == "Open"
            for incident in incidents
        )
        completed_investigations = sum(
            incident.get("investigation_status", "Pending") == "Completed"
            for incident in incidents
        )
        resolved_incidents = sum(
            incident.get("incident_status", "Open") == "Resolved"
            for incident in incidents
        )
        verified_remediations = sum(
            incident.get("remediation_status") == "Executed"
            and incident.get("verification_status") == "Verified"
            for incident in incidents
        )

        # Expand the newest open incident by default.
        open_incident_ids = [
            int(incident.get("incident_id"))
            for incident in incidents
            if incident.get("incident_status", "Open") == "Open"
            and str(incident.get("incident_id", "")).isdigit()
        ]
        latest_open_incident_id = max(open_incident_ids) if open_incident_ids else None

        # Retrieve current Prometheus alert states.
        try:
            alert_response = requests.get(
                f"{PROMETHEUS_URL}/api/v1/alerts",
                timeout=3,
            )
            alert_response.raise_for_status()
            alert_payload = alert_response.json()

            # Validate the Prometheus response shape.
            if (
                not isinstance(alert_payload, dict)
                or alert_payload.get("status") != "success"
                or not isinstance(alert_payload.get("data"), dict)
                or not isinstance(alert_payload["data"].get("alerts"), list)
            ):
                raise ValueError("Invalid Prometheus alert response.")
            current_alerts = alert_payload["data"]["alerts"]

            # Count only alerts currently firing.
            firing_alerts = sum(
                isinstance(alert, dict) and alert.get("state") == "firing"
                for alert in current_alerts
            )
        except (requests.RequestException, ValueError, TypeError, KeyError):

            # Display unavailable monitoring distinctly from zero firing alerts.
            firing_alerts = "Unavailable"

        # Display incident overview metrics.
        metric_col1, metric_col2, metric_col3, metric_col4 = st.columns(4)
        with metric_col1:
            st.metric("Total Incidents", total_incidents)
        with metric_col2:
            st.metric("Active Incidents", active_incidents)
        with metric_col3:
            st.metric("Investigations Completed", completed_investigations)
        with metric_col4:
            st.metric("Resolved Incidents", resolved_incidents)

        # Display alert and remediation metrics.
        metric_col5, metric_col6 = st.columns(2)
        with metric_col5:
            st.metric("Firing Alerts", firing_alerts)
        with metric_col6:
            st.metric("Verified Remediations", verified_remediations)

        # Display an empty state when no incidents exist.
        if not incidents:
            st.info("No incidents recorded yet. Use Incident Simulation to start a test.")
            return
        st.markdown("### Incident History")

        # Extract a clean Markdown report from the stored report payload.
        def extract_investigation_report(raw_report):
            import ast
            import re

            # Direct dictionary payloads are the most reliable API shape.
            if isinstance(raw_report, dict):
                report_value = raw_report.get("report")
                if isinstance(report_value, str) and report_value.strip():
                    return report_value.strip()
                return None

            # Convert text payloads and remove the outer report metadata if present.
            report_text = str(raw_report or "").strip()
            if not report_text:
                return None
            marker = "## Root Cause Analyst Report"
            marker_pos = report_text.find(marker)
            if marker_pos >= 0:
                report_text = report_text[marker_pos + len(marker):].strip()

            # Parse a Python-style dictionary representation safely when possible.
            brace_pos = report_text.find("{")
            if brace_pos >= 0:
                candidate = report_text[brace_pos:]
                try:
                    parsed = ast.literal_eval(candidate)
                    if isinstance(parsed, dict):
                        report_value = parsed.get("report")
                        if isinstance(report_value, str) and report_value.strip():
                            return report_value.strip()
                except (SyntaxError, ValueError, TypeError):
                    pass

            # Extract a quoted report value from truncated or wrapped metadata.
            match = re.search(r"['\"]report['\"]\s*:\s*(['\"])(.*?)\1", report_text, re.DOTALL)
            if match:
                report_value = match.group(2)
                report_value = report_value.replace("\\n", "\n").replace("\\r", "")
                return report_value.strip()

            # Normalize escaped line breaks and remove raw agent-output wrappers.
            report_text = report_text.replace("\\n", "\n").replace("\\r", "")
            report_text = re.sub(r"^\s*```(?:markdown)?\s*", "", report_text, flags=re.IGNORECASE)
            report_text = re.sub(r"\s*```\s*$", "", report_text)
            return report_text.strip() or None

        # Render each incident as an expandable panel.
        for incident in incidents:
            incident_id = incident.get("incident_id")
            if incident_id is None:
                continue

            # Read incident fields with safe display defaults.
            alert_name = incident.get("alert_name") or "Unknown Alert"
            severity = incident.get("severity") or "Unknown"
            investigation_status = incident.get("investigation_status") or "Pending"
            incident_status = incident.get("incident_status") or "Open"
            alert_status = incident.get("alert_status") or "Firing"
            remediation_status = incident.get("remediation_status") or "Not Performed"
            verification_status = incident.get("verification_status") or "Not Verified"
            endpoint = incident.get("endpoint") or "Not specified"

            # Create the incident panel title.
            expander_title = (
                f"Incident #{incident_id} · {alert_name} · {incident_status}"
            )

            # Expand only the latest open incident by default.
            with st.expander(
                expander_title,
                expanded=(str(incident_id) == str(latest_open_incident_id)),
            ):

                # Display key incident statuses.
                status_col1, status_col2, status_col3, status_col4 = st.columns(4)
                with status_col1:
                    st.metric("Severity", severity)
                with status_col2:
                    st.metric("Investigation", investigation_status)
                with status_col3:
                    st.metric("Incident", incident_status)
                with status_col4:
                    st.metric("Alert", alert_status)

                # Separate incident information into tabs.
                overview_tab, report_tab, timeline_tab, alert_tab = st.tabs(
                    [
                        "Overview & Actions",
                        "Investigation Report",
                        "Incident Timeline",
                        "Original Alert",
                    ]
                )
                with overview_tab:

                    # Display incident metadata.
                    st.markdown("#### Incident Details")
                    detail_col1, detail_col2 = st.columns(2)
                    with detail_col1:
                        st.write("**Endpoint:**", endpoint)
                        st.write("**Severity:**", severity)
                        st.write("**Started:**", incident.get("started_at") or "Unavailable")
                    with detail_col2:
                        st.write("**Last Updated:**", incident.get("updated_at") or "Unavailable")
                        st.write("**Alert Cleared At:**", incident.get("alert_cleared_at") or "Not cleared")
                        st.write("**Resolved At:**", incident.get("resolved_at") or "Not resolved")
                    st.divider()
                    st.markdown("#### Remediation & Recovery")
                    remediation_col1, remediation_col2 = st.columns(2)
                    with remediation_col1:
                        st.write("**Remediation Status:**", remediation_status)

                        # Decode the stored proposal so users see its fields, not raw JSON text.
                        stored_proposal = incident.get("remediation_action")
                        proposal_data = None
                        if stored_proposal:
                            try:
                                proposal_data = json.loads(stored_proposal) if isinstance(stored_proposal, str) else stored_proposal
                            except (json.JSONDecodeError, TypeError):
                                proposal_data = None
                        if isinstance(proposal_data, dict):
                            st.write("**Proposed Action:**", proposal_data.get("description") or proposal_data.get("action") or "Proposal details unavailable")
                            critic_review = proposal_data.get("critic_review")
                            if isinstance(critic_review, dict):
                                critic_decision = str(critic_review.get("decision") or "pending").replace("_", " ").title()
                                st.write("**Remediation Safety Critic:**", critic_decision)
                                if critic_review.get("reason"):
                                    st.caption(critic_review["reason"])
                            if proposal_data.get("reason"):
                                st.write("**Reason:**", proposal_data["reason"])
                            if proposal_data.get("execution_scope"):
                                st.write("**Scope:**", proposal_data["execution_scope"])
                            steps = proposal_data.get("recommended_steps")
                            if isinstance(steps, list) and steps:
                                st.write("**Recommended Steps:**")
                                for step in steps:
                                    st.markdown(f"- {step}")
                            st.caption(f"Action type: {proposal_data.get('action', 'unknown')} | Automated execution: {'Supported' if proposal_data.get('execution_supported') else 'Not supported'}")
                        else:
                            st.write("**Proposed Action:**", stored_proposal or "No action proposed")
                        st.write("**Workflow Resume Status:**", incident.get("remediation_resume_status") or "Not required")
                    with remediation_col2:
                        st.write("**Verification Status:**", verification_status)
                        if remediation_status == "Manual Guidance" and verification_status == "Verified":
                            st.caption("Verification method: operator-confirmed manual recovery")
                        st.write("**Execution Result:**", incident.get("remediation_result") or "No execution performed")

                    # Display workflow errors if recorded.
                    resume_error = incident.get("remediation_resume_error")
                    if resume_error:
                        st.warning(f"Last workflow error: {resume_error}")

                    # Explain the current incident lifecycle.
                    if (
                        alert_status == "Cleared"
                        and incident_status == "Open"
                        and verification_status != "Verified"
                    ):
                        st.info(
                            "The monitoring alert has cleared, but the incident remains open "
                            "because recovery has not been verified."
                        )
                    elif (
                        alert_status == "Firing"
                        and incident_status == "Open"
                        and remediation_status == "Executed"
                        and verification_status == "Verified"
                    ):
                        st.info(
                            "Recovery is verified. The incident remains open until Alertmanager "
                            "confirms that this exact alert episode has cleared."
                        )
                    elif incident_status == "Resolved" and alert_status == "Firing":
                        st.warning(
                            "Lifecycle mismatch: the incident is resolved but Alertmanager still "
                            "reports this alert as firing. Check Alertmanager connectivity and reconciliation."
                        )
                    elif incident_status == "Resolved" and alert_status == "Cleared":
                        if remediation_status == "Manual Guidance":
                            st.success("Incident closed after operator-confirmed recovery. No automated remediation was executed.")
                        elif (
                            alert_name.casefold() == "applicationhttp500"
                            and endpoint == "/test-error"
                        ):
                            st.success(
                                "The approved simulated-fault remediation executed, endpoint "
                                "recovery was verified, and Alertmanager cleared the alert."
                            )
                        else:
                            st.success(
                                "The incident was resolved after successful remediation, "
                                "recovery verification, and alert clearance."
                            )
                    elif investigation_status == "Investigating":
                        st.info("The AI investigation is currently running.")
                    elif investigation_status == "Pending":
                        st.info("The investigation is waiting to start.")
                    st.divider()
                    st.markdown("#### Workflow Controls")

                    # Show the investigation error when an investigation has failed.
                    investigation_error = incident.get("error")
                    if investigation_status == "Failed" and investigation_error:
                        st.error(f"Investigation error: {investigation_error}")

                    # Detect a completed report that the Critic rejected.
                    report_has_revision_decision = any(
                        line.strip().casefold() == "decision: revise"
                        for line in str(incident.get("report") or "").splitlines()
                    )

                    # Permit a rerun only after the rejected remediation workflow is complete.
                    is_critic_revision_retry = (
                        investigation_status == "Completed"
                        and incident_status == "Open"
                        and alert_status == "Firing"
                        and remediation_status == "Rejected"
                        and incident.get("remediation_resume_status") == "Completed"
                        and report_has_revision_decision
                    )

                    # Preserve the existing retry option for failed investigations.
                    is_failed_retry = (
                        investigation_status == "Failed"
                        and incident_status == "Open"
                    )

                    # Display the appropriate investigation control.
                    if is_failed_retry or is_critic_revision_retry:
                        retry_button_label = (
                            "Re-run Investigation"
                            if is_critic_revision_retry
                            else "Retry Investigation"
                        )

                        if st.button(
                            retry_button_label,
                            key=f"retry_investigation_{incident_id}",
                            type="primary",
                            use_container_width=True,
                        ):
                            try:
                                with st.spinner(
                                    "Running the investigation again..."
                                    if is_critic_revision_retry
                                    else "Retrying investigation..."
                                ):
                                    retry_response = API_SESSION.post(
                                        f"{FASTAPI_URL}/incidents/{incident_id}/investigation/retry",
                                        timeout=30,
                                    )
                                    retry_response.raise_for_status()
                                st.success("Investigation run scheduled.")
                                st.rerun()
                            except requests.RequestException as error:
                                st.error(f"Investigation retry failed: {error}")

                    # Generate a proposal only after investigation is complete.
                    if (
                        investigation_status == "Completed"
                        and incident_status == "Open"
                        and remediation_status in {"Not Started", "Not Performed", "Start Failed"}
                    ):
                        if st.button(
                            "Generate Remediation Proposal",
                            key=f"propose_{incident_id}",
                            use_container_width=True,
                        ):
                            try:
                                with st.spinner("Generating remediation proposal..."):
                                    proposal_response = API_SESSION.post(
                                        f"{FASTAPI_URL}/incidents/{incident_id}/remediation/start",
                                        timeout=120,
                                    )
                                    proposal_response.raise_for_status()
                                st.success("Remediation proposal generated.")
                                st.rerun()
                            except requests.RequestException as error:
                                st.error(f"Proposal generation failed: {error}")

                    # Keep remediation explicitly human-approved.
                    elif remediation_status == "Awaiting Approval":
                        st.warning("A remediation proposal is waiting for your decision.")
                        approve_col, reject_col = st.columns(2)
                        with approve_col:
                            if st.button(
                                "Approve Remediation",
                                key=f"approve_{incident_id}",
                                type="primary",
                                use_container_width=True,
                            ):
                                try:
                                    with st.spinner("Resuming the approved remediation workflow..."):
                                        submit_remediation_decision(
                                            incident_id,
                                            "approve",
                                            timeout=120,
                                        )
                                    st.success("Approval submitted. The workflow response has been recorded.")
                                    st.rerun()
                                except requests.RequestException as error:
                                    st.error(f"Approval failed: {error}")
                        with reject_col:
                            if st.button(
                                "Reject Remediation",
                                key=f"reject_{incident_id}",
                                use_container_width=True,
                            ):
                                try:
                                    submit_remediation_decision(
                                        incident_id,
                                        "reject",
                                        timeout=30,
                                    )
                                    st.warning(
                                        "Remediation rejected. The incident remains open until recovery is independently verified."
                                    )
                                    st.rerun()
                                except requests.RequestException as error:
                                    st.error(f"Rejection failed: {error}")

                    # Allow retrying an approved workflow after a failure.
                    elif (
                        incident_status == "Open"
                        and remediation_status in {"Approved", "Executed"}
                        and verification_status != "Verified"
                    ):
                        st.info(
                            "This workflow has already been approved. You can resume it to continue execution or recovery verification. "
                            "Completed remediation steps are not repeated."
                        )
                        if st.button(
                            "Resume Approved Workflow",
                            key=f"resume_{incident_id}",
                            type="primary",
                            use_container_width=True,
                        ):
                            try:
                                with st.spinner("Resuming the saved workflow..."):
                                    submit_remediation_decision(
                                        incident_id,
                                        "approve",
                                        timeout=120,
                                    )
                                st.success("The approved workflow was resumed.")
                                st.rerun()
                            except requests.RequestException as error:
                                st.error(f"Workflow resume failed: {error}")
                    elif remediation_status == "Manual Guidance":
                        st.info("Manual diagnostic guidance was approved. No automated action was executed.")
                        if (
                            incident_status == "Open"
                            and investigation_status == "Completed"
                            and alert_status == "Cleared"
                            and verification_status != "Verified"
                        ):
                            st.warning("Only confirm resolution after checking that the affected service has recovered.")
                            verification_note = st.text_area(
                                "Record the recovery checks you performed",
                                key=f"manual_resolution_note_{incident_id}",
                                height=90,
                            )
                            if st.button(
                                "Confirm Manual Recovery & Resolve",
                                key=f"manual_resolve_{incident_id}",
                                type="primary",
                                use_container_width=True,
                            ):
                                try:
                                    response = API_SESSION.post(
                                        f"{FASTAPI_URL}/incidents/{incident_id}/resolve-manual",
                                        json={"confirmed": True, "verification_note": verification_note},
                                        timeout=15,
                                    )
                                    response.raise_for_status()
                                    st.success("Manual recovery recorded and incident resolved.")
                                    st.rerun()
                                except requests.RequestException as error:
                                    # Capture the HTTP response returned by FastAPI when available.
                                    error_response = getattr(error, "response", None)

                                    if error_response is not None:
                                        # Prefer FastAPI's structured detail message over requests' generic 409 text.
                                        try:
                                            error_payload = error_response.json()
                                        except ValueError:
                                            error_payload = {}

                                        if isinstance(error_payload, dict):
                                            error_detail = (
                                                error_payload.get("detail")
                                                or error_payload.get("message")
                                                or error_response.text
                                                or str(error)
                                            )
                                        else:
                                            error_detail = error_response.text or str(error)

                                        # Show the exact backend status and rejection reason in the dashboard.
                                        st.error(
                                            f"Manual resolution failed (HTTP {error_response.status_code}): "
                                            f"{error_detail}"
                                        )
                                    else:
                                        # Show connection and timeout failures when no HTTP response exists.
                                        st.error(f"Manual resolution failed: {error}")
                    elif remediation_status == "Execution Uncertain":
                        st.error("Docker restart timed out and its outcome is uncertain. Do not retry automatically; verify the sre-postgres container state before taking further action.")
                    elif remediation_status == "Rejected":
                        st.info("The remediation proposal was rejected. No remediation was executed by this decision.")
                with report_tab:

                    # Retrieve and extract the investigation report.
                    report = incident.get("report")
                    clean_report = extract_investigation_report(report)
                    if clean_report:

                        # Render the cleaned report as Markdown with real line breaks.
                        clean_report = clean_report.replace("\\\\\\\n", "\n")
                        st.markdown(clean_report.replace("\\n", "\n"))

                        # Keep raw output available for troubleshooting only.
                        with st.expander("View Raw Agent Output"):
                            st.text(report)
                    else:
                        st.info("The AI investigation report is not available yet.")

                    # Display any investigation error.
                    if incident.get("error"):
                        st.error(f"Investigation failed: {incident.get('error')}")
                with timeline_tab:

                    # Load timeline data only when the operator explicitly requests it.
                    timeline_cache_key = f"incident_timeline_{incident_id}"
                    cached_events = st.session_state.get(timeline_cache_key)
                    if st.button(
                        "Refresh Timeline" if cached_events is not None else "Load Timeline",
                        key=f"load_timeline_{incident_id}",
                        use_container_width=True,
                    ):
                        try:
                            timeline_response = API_SESSION.get(
                                f"{FASTAPI_URL}/incidents/{incident_id}/events",
                                timeout=10,
                            )
                            timeline_response.raise_for_status()
                            timeline_data = timeline_response.json()
                            if not isinstance(timeline_data, dict):
                                raise ValueError("Invalid incident timeline response.")
                            cached_events = timeline_data.get("events", [])
                            if not isinstance(cached_events, list):
                                raise ValueError("Incident timeline events have an invalid format.")
                            st.session_state[timeline_cache_key] = cached_events
                        except (requests.RequestException, ValueError, TypeError) as error:
                            st.warning(f"Could not load incident timeline: {error}")
                            cached_events = None

                    # Render the previously loaded timeline without another API request.
                    if cached_events is not None:
                        if cached_events:
                            for event in cached_events:
                                event_time = event.get("timestamp") or "Time unavailable"
                                event_type = event.get("event_type") or "Event"
                                event_detail = event.get("description") or ""
                                actor = event.get("actor") or "Unknown"
                                st.markdown(f"**{event_time} · {event_type}**")
                                st.caption(f"Actor: {actor}")
                                if event_detail:
                                    st.write(event_detail)
                                st.divider()
                        else:
                            st.info("No timeline events recorded for this incident.")
                    else:
                        st.caption("Select Load Timeline to retrieve this incident's audit events.")
                with alert_tab:

                    # Display the original alert payload saved with the incident.
                    original_alert = incident.get("original_alert") or incident.get("alert_payload")
                    if original_alert:
                        st.json(original_alert)
                    else:
                        st.info("Original alert payload is not available.")

    # Handle incidents API request errors.
    except requests.RequestException as error:
        st.error(f"Could not load incident management data: {error}")

# Render the incident management section.
incident_management()
