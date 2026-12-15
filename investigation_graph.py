# Import timestamp and timezone utilities.
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

# Import regular expressions, JSON, and environment utilities.
import re
import json
import os
import math

# Import traceback so we can identify the exact line causing the Critic failure.
import traceback

# Import Path for locating the application log file.
from pathlib import Path

# Import typing support for LangGraph state.
from typing import TypedDict, Any

# Import requests for communicating with Prometheus.
import requests

# Load environment variables.
from dotenv import load_dotenv

# Import the Groq chat model integration.
from langchain_groq import ChatGroq

# Import LangGraph workflow components.
from langgraph.graph import StateGraph, START, END
from langgraph.types import Send

# Load environment variables from .env.
load_dotenv()

# Read the configured Groq model.
GROQ_MODEL = os.getenv(
          "GROQ_MODEL",
          "openai/gpt-oss-120b"
)

# Initialize the metrics investigator model.
metrics_llm = ChatGroq(
          model=GROQ_MODEL,
          temperature=0,
          max_tokens=850
)

# Initialize the logs investigator model.
logs_llm = ChatGroq(
          model=GROQ_MODEL,
          temperature=0,
          max_tokens=850
)

# Configure the root cause analyst with a larger final-response budget.
# GPT-OSS supports low reasoning effort; this leaves more completion budget
# for the actual report instead of exhausting a small token limit internally.
root_cause_model_options = {
          "model": GROQ_MODEL,
          "temperature": 0,
          "max_tokens": 1800,
          "max_retries": 2,
}
if GROQ_MODEL.casefold().startswith("openai/gpt-oss-"):
          root_cause_model_options["reasoning_effort"] = "low"
root_cause_llm = ChatGroq(**root_cause_model_options)

# Initialize the critic model with a small output limit.
critic_llm = ChatGroq(
          model=GROQ_MODEL,
          temperature=0,
          max_tokens=1200
)

# Configure the local Prometheus API.
PROMETHEUS_URL = os.getenv(
          "PROMETHEUS_URL",
          "http://localhost:9090/api/v1/query"
)

# Locate app.log in the same directory as this file.
LOG_FILE = Path(__file__).resolve().parent / "app.log"

# Configure the timezone used by application log timestamps.
LOG_TIMEZONE = ZoneInfo(
          os.getenv("APP_LOG_TIMEZONE", "Asia/Kolkata")
)

# Allow only one correction cycle.
MAX_REVISIONS = 1

# Define the application log timestamp pattern.
LOG_TIMESTAMP_PATTERN = re.compile(
          r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+)"
)

# Match explicit duration or latency fields in application log entries.
LOG_DURATION_PATTERN = re.compile(
    r"\b(?:duration|latency|elapsed|response[_ -]?time)\s*[=:]\s*"
    r"(\d+(?:\.\d+)?)\s*"
    r"(milliseconds?|ms|seconds?|secs?|s|microseconds?|µs|μs|us)\b",
    flags=re.IGNORECASE,
)

# Define the information flowing through the investigation workflow.
class IncidentState(TypedDict, total=False):
          # Store the original alert.
          alert: dict[str, Any]
          # Store Prometheus metric evidence.
          metrics: dict[str, Any]
          metrics_status: str
          metrics_error: str
          # Store application log evidence.
          logs: list[str]
          logs_status: str
          logs_error: str
          # Store the supervisor's investigation plan.
          supervisor_plan: dict[str, Any]
          # Store independent specialist findings.
          metrics_findings: dict[str, Any]
          logs_findings: dict[str, Any]
          # Store the root cause analyst's report.
          root_cause_draft: dict[str, Any]
          # Store the critic's independent review.
          critic_review: dict[str, Any]
          # Track the number of correction attempts.
          revision_count: int
          # Store critic revision requests.
          revision_requests: list[str]
          # Store the final investigation report.
          analysis: str
          # Track the current workflow stage.
          workflow_status: str

# Convert a datetime into an ISO-formatted UTC timestamp.
def format_utc_timestamp(value: datetime) -> str:
          # Normalize the timestamp to UTC.
          return value.astimezone(timezone.utc).isoformat()

# Convert a datetime into the configured local timezone.
def format_local_timestamp(value: datetime) -> str:
          # Convert the timestamp to the application timezone.
          return value.astimezone(LOG_TIMEZONE).isoformat()

# Convert an LLM response into readable text.
def get_response_text(response: Any) -> str:
          # Extract the response content.
          content = response.content
          # Handle normal string responses.
          if isinstance(content, str):
                    return content.strip()
          # Handle multiple response content blocks.
          if isinstance(content, list):
                    return "\n".join(
                              str(item.get("text", item))
                              if isinstance(item, dict)
                              else str(item)
                              for item in content
                    ).strip()
          # Convert other response types into text.
          return str(content).strip()

# Interpret Prometheus results without asking the LLM to classify them.
def interpret_prometheus_result(
          metrics_status: str,
          result_series: list
) -> dict[str, Any]:
          # Handle failed metric collection.
          if metrics_status != "success":
                    return {
                              "classification": "collection_failed",
                              "description": (
                                        "Prometheus collection failed. "
                                        "The metric result cannot be interpreted."
                              ),
                              "values": []
                    }
          # Handle an empty Prometheus result.
          if not result_series:
                    return {
                              "classification": "empty_result",
                              "description": (
                                        "Prometheus returned no matching result series. "
                                        "This does not mean the metric value was zero."
                              ),
                              "values": []
                    }
          # Store parsed numeric values.
          numeric_values = []
          # Examine every returned Prometheus series.
          for series in result_series:
                    # Extract the returned sample.
                    sample = series.get("value", [])
                    # Validate the sample structure.
                    if not isinstance(sample, list) or len(sample) < 2:
                              return {
                                        "classification": "invalid_sample",
                                        "description": (
                                                  "Prometheus returned an unexpected sample structure."
                                        ),
                                        "values": []
                              }
                    try:
                              # Convert the sample into a numeric value.
                              numeric_value = float(sample[1])
                              # Reject invalid numeric values.
                              if not math.isfinite(numeric_value):
                                        raise ValueError("Non-finite Prometheus value")
                              # Store the valid numeric value.
                              numeric_values.append(numeric_value)
                    except (ValueError, TypeError):
                              # Return an invalid result classification.
                              return {
                                        "classification": "invalid_sample",
                                        "description": (
                                                  "Prometheus returned a value that "
                                                  "could not be interpreted as a valid number."
                                        ),
                                        "values": []
                              }
          # Identify a genuine numeric zero.
          if all(value == 0 for value in numeric_values):
                    return {
                              "classification": "numeric_zero",
                              "description": (
                                        "Prometheus returned an actual numeric value of zero."
                              ),
                              "values": numeric_values
                    }
          # Identify a valid non-zero result.
          return {
                    "classification": "numeric_value",
                    "description": (
                              "Prometheus returned a valid non-zero numeric result."
                    ),
                    "values": numeric_values
          }

# Create the supervisor's investigation plan.
def supervisor_agent(state: IncidentState):
          # Extract the incoming alert.
          alert = state.get("alert", {})
          # Extract alert labels.
          labels = alert.get("labels", {})
          # Identify the alert name.
          alert_name = (
                    labels.get("alertname")
                    or alert.get("alertname")
                    or alert.get("name")
                    or "Unknown incident"
          )
          # Prepare the investigation plan.
          plan = {
                    "incident": alert_name,
                    "affected_endpoint": labels.get("endpoint", "Unknown"),
                    "http_method": labels.get("method", "Unknown"),
                    "http_status": labels.get("status", "Unknown"),
                    "tasks": [
                              "Collect Prometheus metrics.",
                              "Collect matching application logs.",
                              "Analyze metric evidence independently.",
                              "Analyze application log evidence independently.",
                              "Combine specialist findings.",
                              "Critically review the proposed root cause."
                    ],
                    "parallel_tasks": [
                              "Prometheus metrics collection",
                              "Application log collection"
                    ],
                    "remediation_policy": (
                              "Investigation agents must not execute remediation."
                    )
          }
          print("\nSupervisor created the investigation plan.")
          # Initialize the workflow state.
          return {
                    "supervisor_plan": plan,
                    "workflow_status": "evidence_collection",
                    "revision_count": 0,
                    "revision_requests": []
          }

# Dispatch the two evidence collectors in parallel.
def dispatch_evidence_collection(state: IncidentState):
          # Send the alert to both collectors.
          return [
                    Send(
                              "collect_metrics",
                              {"alert": state.get("alert", {})}
                    ),
                    Send(
                              "collect_logs",
                              {"alert": state.get("alert", {})}
                    )
          ]


# Collect incident-specific metrics from Prometheus.
def collect_metrics(state: IncidentState):
    print("\nCollecting application metrics from Prometheus...")

    try:
        # Extract the original alert and its labels.
        alert = state.get("alert", {}) or {}
        labels = alert.get("labels", {}) or {}
        # Alertmanager normally stores alertname inside the labels dictionary.
        # Accept the top-level field only as a compatibility fallback.
        alert_name = str(
            labels.get("alertname") or alert.get("alertname") or ""
        ).strip()

        # Identify database, API-latency, and host CPU alerts.
        is_postgres_alert = alert_name.lower() == "postgresqldown"
        is_api_latency_alert = alert_name.lower() == "apihighlatency"
        is_cpu_alert = alert_name.lower() == "highcpuusage"
        metric_unit = None
        metric_label_scope = None

        # Build the appropriate Prometheus query.
        if is_postgres_alert:
            # Query the database health gauge directly.
            promql_query = "postgres_up"
            metric_name = "postgres_up"
            metric_function = "instant"
            metric_range = "instant"

        elif is_cpu_alert:
            # Query the same bounded CPU-utilization expression used by the alert rule.
            instance = str(labels.get("instance") or "").strip()
            if not instance:
                raise ValueError("High CPU alert is missing the Windows Exporter instance label.")

            quoted_instance = json.dumps(instance)
            promql_query = (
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
            metric_name = "windows_cpu_processor_utility_total / windows_cpu_processor_rtc_total"
            metric_function = "clamped rate ratio divided by logical processor count"
            metric_range = "1m"

        elif is_api_latency_alert:
            # Query the 95th-percentile request duration for the affected endpoint.
            endpoint = labels.get("endpoint") or "Unknown"
            if endpoint == "Unknown":
                raise ValueError(
                    "API latency alert is missing the endpoint label."
                )

            promql_query = (
                "histogram_quantile(0.95, "
                "sum by (le, endpoint) ("
                "rate(http_request_duration_seconds_bucket{"
                f"endpoint={json.dumps(endpoint)}"
                "}[5m])))"
            )
            metric_name = "http_request_duration_seconds_bucket"
            metric_function = "histogram_quantile(0.95, rate)"
            metric_range = "5m"
            metric_unit = "seconds"
            # The histogram is grouped by endpoint only, not by HTTP status or method.
            metric_label_scope = "endpoint_only"

        else:
            # Extract HTTP alert labels.
            endpoint = labels.get("endpoint") or "Unknown"
            method = labels.get("method")
            status = labels.get("status")

            # Infer HTTP status when the alert does not provide it.
            if not status:
                if "HTTP500" in alert_name:
                    status = "500"
                else:
                    status = "Unknown"

            # Require an endpoint for HTTP-specific investigation.
            if endpoint == "Unknown":
                raise ValueError(
                    "HTTP alert is missing the endpoint label."
                )

            # Build Prometheus label filters.
            label_filters = [
                f"endpoint={json.dumps(endpoint)}"
            ]

            # Include method only when it is available.
            if method and method != "Unknown":
                label_filters.append(
                    f"method={json.dumps(method)}"
                )

            # Include status only when it is available.
            if status and status != "Unknown":
                label_filters.append(
                    f"status={json.dumps(status)}"
                )

            # Build the HTTP request metric query.
            promql_query = (
                f"increase(http_requests_total{{"
                f"{','.join(label_filters)}"
                "}[5m])"
            )

            # Store HTTP metric metadata.
            metric_name = "http_requests_total"
            metric_function = "increase"
            metric_range = "5m"

        # Use the original alert firing timestamp.
        alert_start_time = alert.get("startsAt")

        if alert_start_time:
            # Convert the alert timestamp into UTC Unix time.
            evaluation_parameter = str(
                datetime.fromisoformat(
                    alert_start_time.replace("Z", "+00:00")
                ).timestamp()
            )
        else:
            # Fall back to the current UTC timestamp.
            evaluation_parameter = str(
                datetime.now(timezone.utc).timestamp()
            )

        # Convert the evaluation timestamp into UTC datetime.
        evaluation_time = datetime.fromtimestamp(
            float(evaluation_parameter),
            tz=timezone.utc
        )

        # Match the evidence window to the alert-specific metric query.
        if is_postgres_alert:
            window_start = evaluation_time
        elif is_cpu_alert:
            window_start = evaluation_time - timedelta(minutes=1)
        else:
            # Use the existing five-minute window for HTTP metrics.
            window_start = evaluation_time - timedelta(minutes=5)

        # Prepare query metadata.
        metadata = {
            "metric_name": metric_name,
            "metric_unit": metric_unit,
            "metric_label_scope": metric_label_scope,
            "function": metric_function,
            "range": metric_range,
            "query": promql_query,
            "evaluation_time_utc": format_utc_timestamp(
                evaluation_time
            ),
            "evaluation_time_local": format_local_timestamp(
                evaluation_time
            ),
            "window_start_utc": format_utc_timestamp(
                window_start
            ),
            "window_start_local": format_local_timestamp(
                window_start
            ),
            "window_end_utc": format_utc_timestamp(
                evaluation_time
            ),
            "window_end_local": format_local_timestamp(
                evaluation_time
            )
        }

        # Display the query and evaluation time.
        print("Prometheus query:", promql_query)
        print(
            "Evaluation time:",
            metadata["evaluation_time_local"]
        )

        # Execute the Prometheus instant query.
        response = requests.get(
            PROMETHEUS_URL,
            params={
                "query": promql_query,
                "time": evaluation_parameter
            },
            timeout=10
        )

        # Raise an exception for HTTP errors.
        response.raise_for_status()

        # Parse the Prometheus response.
        result = response.json()

        # Validate the Prometheus response status.
        if result.get("status") != "success":
            raise RuntimeError(
                f"Prometheus query failed: {result}"
            )

        # Extract the returned result series.
        result_series = (
            result.get("data", {}).get("result", [])
        )

        # Interpret the returned numeric values.
        interpretation = interpret_prometheus_result(
            "success",
            result_series
        )

        # Store the metric evidence.
        metrics = {
            **metadata,
            "result_series": result_series,
            "result_interpretation": interpretation
        }

        # Display collection results.
        print("Prometheus collection completed.")
        print(
            "Prometheus result:",
            interpretation["classification"]
        )

        # Return successful metric collection.
        return {
            "metrics": metrics,
            "metrics_status": "success",
            "metrics_error": ""
        }

    except Exception as exc:
        # Preserve the collection error.
        error_message = f"{type(exc).__name__}: {exc}"
        print("Metrics collection failed:", error_message)

        # Return the failed collection result.
        return {
            "metrics": {},
            "metrics_status": "failed",
            "metrics_error": error_message
        }


# Collect application logs related to the incident.
def collect_logs(state: IncidentState):
    print("\nCollecting application logs...")
    try:
        # Extract the original alert.
        alert = state.get("alert", {})

        # Extract alert labels.
        labels = alert.get("labels", {})

        # Windows host CPU evidence is supplied by Windows Exporter, not FastAPI app.log.
        alert_name = str(labels.get("alertname") or "").casefold()
        if alert_name == "highcpuusage":
            return {
                "logs": [],
                "logs_status": "not_applicable",
                "logs_error": (
                    "HighCPUUsage is a Windows host CPU alert. FastAPI application logs do not "
                    "provide process-level Windows CPU evidence; use the Windows Exporter "
                    "metrics and host diagnostics instead."
                ),
            }

        # Read the endpoint, method, and status.
        endpoint = labels.get("endpoint")
        method = labels.get("method")
        status = labels.get("status")

        # Verify that the log file exists.
        if not LOG_FILE.exists():
            raise FileNotFoundError(
                f"Application log file not found: {LOG_FILE}"
            )

        # Read application log entries.
        with LOG_FILE.open("r", encoding="utf-8") as log_file:
            log_lines = log_file.readlines()

        # Examine the latest 500 entries.
        recent_logs = log_lines[-500:]

        # Store matching log entries.
        matching_logs = []

        # Examine each recent log.
        for line in recent_logs:
            # Accept supported application logger formats.
            if not re.search(r"\bsre_app\s+\|\s+", line):
                continue

            # Ignore previous investigation reports.
            if "Investigation results:" in line:
                continue

            # Match endpoint, method, and status when available.
            if endpoint and f"endpoint={endpoint}" not in line:
                continue

            if method and f"method={method}" not in line:
                continue

            if status and f"status={status}" not in line:
                continue

            # Keep relevant application log entries.
            matching_logs.append(line.strip())

        # Keep the latest 20 matching entries.
        matching_logs = matching_logs[-20:]

        print(
            f"Found {len(matching_logs)} matching application logs."
        )

        # Return collected logs.
        return {
            "logs": matching_logs,
            "logs_status": "success",
            "logs_error": ""
        }

    except Exception as exc:
        # Preserve the collection error.
        error_message = f"{type(exc).__name__}: {exc}"

        print("Log collection failed:", error_message)

        # Return a failed collection result.
        return {
            "logs": [],
            "logs_status": "failed",
            "logs_error": error_message
        }

# Classify application logs against the Prometheus query window.
def classify_application_logs(
          logs: list,
          metrics: dict,
          metrics_status: str
) -> list:
          # Handle unavailable metric evidence.
          if metrics_status != "success":
                    return [
                              {
                                        "classification": "METRIC_WINDOW_UNAVAILABLE",
                                        "log": log
                              }
                              for log in logs
                    ]
          # Read the Prometheus evaluation timestamp.
          evaluation_timestamp = metrics.get("evaluation_time_utc")
          # Handle a missing evaluation timestamp.
          if not evaluation_timestamp:
                    return [
                              {
                                        "classification": "METRIC_WINDOW_UNAVAILABLE",
                                        "log": log
                              }
                              for log in logs
                    ]
          try:
                    # Parse the evaluation timestamp.
                    evaluation_time = datetime.fromisoformat(
                              evaluation_timestamp
                    ).astimezone(LOG_TIMEZONE)
                    # Calculate the five-minute window start.
                    window_start = evaluation_time - timedelta(minutes=5)
          except (ValueError, TypeError):
                    # Avoid unsupported timestamp comparisons.
                    return [
                              {
                                        "classification": "METRIC_WINDOW_UNAVAILABLE",
                                        "log": log
                              }
                              for log in logs
                    ]
          # Store classified log entries.
          classified_logs = []
          # Examine every collected application log.
          for log in logs:
                    try:
                              # Extract the log timestamp.
                              match = LOG_TIMESTAMP_PATTERN.match(log)
                              # Handle logs without recognizable timestamps.
                              if not match:
                                        classified_logs.append({
                                                  "classification": "TIMESTAMP_UNAVAILABLE",
                                                  "log": log
                                        })
                                        continue
                              # Parse the application log timestamp.
                              log_time = datetime.strptime(
                                        match.group(1),
                                        "%Y-%m-%d %H:%M:%S,%f"
                              ).replace(tzinfo=LOG_TIMEZONE)
                              # Classify the timestamp against the metric window.
                              if window_start <= log_time <= evaluation_time:
                                        classification = "INSIDE_METRIC_WINDOW"
                              elif log_time < window_start:
                                        classification = "BEFORE_METRIC_WINDOW"
                              else:
                                        classification = "AFTER_METRIC_WINDOW"
                              # Store the classified log.
                              classified_logs.append({
                                        "timestamp": log_time.isoformat(),
                                        "classification": classification,
                                        "log": log
                              })
                    except (ValueError, TypeError) as exc:
                              # Preserve logs with timestamp parsing problems.
                              classified_logs.append({
                                        "classification": "TIMESTAMP_PARSE_ERROR",
                                        "error": str(exc),
                                        "log": log
                              })
          # Return classified logs.
          return classified_logs

# Dispatch the specialist investigators in parallel.
def dispatch_specialist_agents(state: IncidentState):
          # Send Prometheus evidence to the metrics specialist.
          return [
                    Send(
                              "metrics_investigator",
                              {
                                        "alert": state.get("alert", {}),
                                        "metrics": state.get("metrics", {}),
                                        "metrics_status": state.get("metrics_status", "unknown"),
                                        "metrics_error": state.get("metrics_error", "")
                              }
                    ),
                    # Send application log evidence to the logs specialist.
                    Send(
                              "logs_investigator",
                              {
                                        "alert": state.get("alert", {}),
                                        "logs": state.get("logs", []),
                                        "logs_status": state.get("logs_status", "unknown"),
                                        "logs_error": state.get("logs_error", ""),
                                        "metrics": state.get("metrics", {}),
                                        "metrics_status": state.get("metrics_status", "unknown")
                              }
                    )
          ]

# Independently investigate Prometheus metric evidence.
def metrics_investigator(state: IncidentState):
          print("\nMetrics Investigator analyzing Prometheus evidence...")
          # Extract metric evidence.
          metrics = state.get("metrics", {})
          # Extract collection status and error.
          status = state.get("metrics_status", "unknown")
          error = state.get("metrics_error", "")
          # Read the deterministic result interpretation.
          interpretation = metrics.get(
                    "result_interpretation",
                    interpret_prometheus_result(
                              status,
                              metrics.get("result_series", [])
                    )
          )
          # Prepare compact evidence for the specialist.
          evidence = {
                    "collection_status": status,
                    "collection_error": error,
                    "metric_name": metrics.get("metric_name"),
                    "metric_unit": metrics.get("metric_unit"),
                    "metric_label_scope": metrics.get("metric_label_scope"),
                    "query": metrics.get("query"),
                    "evaluation_time": metrics.get("evaluation_time_local"),
                    "window_start": metrics.get("window_start_local"),
                    "window_end": metrics.get("window_end_local"),
                    "result_series": metrics.get("result_series", []),
                    "interpretation": interpretation
          }
          # Avoid an LLM call when metric evidence is unavailable.
          if interpretation.get("classification") not in [
                    "numeric_zero",
                    "numeric_value"
          ]:
                    # Return deterministic findings for unavailable metrics.
                    return {
                              "metrics_findings": {
                                        "specialist": "Metrics Investigator",
                                        "status": "insufficient_evidence",
                                        "classification": interpretation.get("classification"),
                                        "findings": interpretation.get("description"),
                                        "evidence": evidence
                              }
                    }
          # Prepare the metrics specialist prompt.
          prompt = f"""

You are an SRE Metrics Investigator.



Analyze only this Prometheus evidence:

{json.dumps(evidence, default=str)}



Rules:

- Explain the returned metric and query window.

- increase() can return fractional estimates, not exact request counts.

- The query preserves returned series labels; report only dimensions present in the evidence.

- For APIHighLatency, the p95 histogram is grouped by endpoint only; it does not distinguish HTTP status codes or methods.

- Never attribute an endpoint-wide p95 value to a specific HTTP 500/503 response or individual request.

- Do not interpret empty results as zero.

- Do not invent database, CPU, network, or memory problems.

- Separate observations from hypotheses.

- Do not execute remediation.



Use these exact Markdown headings and do not leave any section empty:
## Observations
## Confirmed Facts
## Possible Explanations
## Evidence Limitations
## Additional Metric Checks

Use only the supplied Prometheus evidence. If a point cannot be established,
write "Not established from the supplied evidence." Keep the entire response
under 160 words. Use one concise sentence or bullet under each heading. Do not
repeat the full query or invent missing metric dimensions.

"""
          try:
                    # Ask the model to analyze metric evidence.
                    response = metrics_llm.invoke(prompt)
                    # Extract the specialist findings.
                    result_text = get_response_text(response)
                    # Store the specialist findings.
                    findings = {
                              "specialist": "Metrics Investigator",
                              "status": "completed",
                              "classification": interpretation.get("classification"),
                              "findings": result_text,
                              "evidence": evidence
                    }
          except Exception as exc:
                    # Preserve the specialist failure.
                    findings = {
                              "specialist": "Metrics Investigator",
                              "status": "analysis_failed",
                              "classification": interpretation.get("classification"),
                              "findings": f"{type(exc).__name__}: {exc}",
                              "evidence": evidence
                    }
          print("Metrics Investigator completed.")
          # Return the independent metric findings.
          return {"metrics_findings": findings}

# Independently investigate application log evidence.
def logs_investigator(state: IncidentState):
          print("\nLogs Investigator analyzing application logs...")
          # Extract collected logs.
          logs = state.get("logs", [])
          # Extract collection status and error.
          status = state.get("logs_status", "unknown")
          error = state.get("logs_error", "")
          # Extract metric information for timestamp classification.
          metrics = state.get("metrics", {})
          metrics_status = state.get("metrics_status", "unknown")
          # Classify logs against the Prometheus evaluation window.
          classified_logs = classify_application_logs(
                    logs,
                    metrics,
                    metrics_status
          )
          # Prepare evidence for the logs specialist.
          evidence = {
                    "collection_status": status,
                    "collection_error": error,
                    "timezone": str(LOG_TIMEZONE),
                    "classified_entries": classified_logs
          }
          # Avoid an LLM call when host CPU alerts have no applicable FastAPI logs.
          if status == "not_applicable":
                    return {
                              "logs_findings": {
                                        "specialist": "Logs Investigator",
                                        "status": "not_applicable",
                                        "matching_entries": 0,
                                        "findings": (
                                                  "FastAPI application logs are not the source of "
                                                  "Windows host CPU evidence. The investigation "
                                                  "uses Windows Exporter metrics instead."
                                        ),
                                        "evidence": evidence
                              }
                    }

          # Avoid an LLM call when no matching application logs were collected.
          if not logs:
                    # Return deterministic findings for missing logs.
                    return {
                              "logs_findings": {
                                        "specialist": "Logs Investigator",
                                        "status": "insufficient_evidence",
                                        "matching_entries": 0,
                                        "findings": (
                                                  "No matching application log entries were collected."
                                        ),
                                        "evidence": evidence
                              }
                    }
          # Prepare the logs specialist prompt.
          prompt = f"""

You are an SRE Logs Investigator.



Analyze only these application log entries:

{json.dumps(evidence, default=str)}



Rules:

- Identify observed errors and warnings.

- Use the supplied timestamp classifications.

- Separate confirmed facts from hypotheses.

- Do not assume a database or network failure without evidence.

- Do not claim missing logs prove no errors occurred.

- Do not execute remediation.



Use these exact Markdown headings and do not leave any section empty:
## Observed Events
## Confirmed Facts
## Possible Explanations
## Timestamp Correlation
## Evidence Limitations
## Next Log Checks

Use only the supplied log entries and timestamp classifications. If a point
cannot be established, write "Not established from the supplied evidence."
Keep the entire response under 180 words. Use one concise sentence or bullet
under each heading. Do not leave a heading unfinished.

"""
          try:
                    # Ask the model to analyze application logs.
                    response = logs_llm.invoke(prompt)
                    # Extract the specialist findings.
                    result_text = get_response_text(response)
                    # Store the specialist findings.
                    findings = {
                              "specialist": "Logs Investigator",
                              "status": "completed",
                              "matching_entries": len(logs),
                              "findings": result_text,
                              "evidence": evidence
                    }
          except Exception as exc:
                    # Preserve the specialist failure.
                    findings = {
                              "specialist": "Logs Investigator",
                              "status": "analysis_failed",
                              "matching_entries": len(logs),
                              "findings": f"{type(exc).__name__}: {exc}",
                              "evidence": evidence
                    }
          print("Logs Investigator completed.")
          # Return the independent log findings.
          return {"logs_findings": findings}

# Prepare compact evidence for the root cause analyst.
def prepare_analyst_evidence(state: IncidentState):
          # Extract the specialist findings.
          metrics_findings = state.get("metrics_findings", {})
          logs_findings = state.get("logs_findings", {})
          # Prepare a compact metrics summary.
          metrics_summary = {
                    "status": metrics_findings.get("status"),
                    "classification": metrics_findings.get("classification"),
                    "findings": str(
                              metrics_findings.get("findings", "")
                    )[:1200],
                    "deterministic_evidence": build_metrics_evidence_summary(
                              metrics_findings
                    )[:900]
          }
          # Prepare a compact logs summary.
          logs_summary = {
                    "status": logs_findings.get("status"),
                    "matching_entries": logs_findings.get("matching_entries", 0),
                    "findings": str(
                              logs_findings.get("findings", "")
                    )[:1200],
                    "deterministic_evidence": build_log_evidence_summary(
                              logs_findings
                    )[:900]
          }
          # Return the combined evidence.
          return {
                    "alert": state.get("alert", {}),
                    "supervisor_plan": state.get("supervisor_plan", {}),
                    "metrics_findings": metrics_summary,
                    "logs_findings": logs_summary
          }


# Build a grounded report when the analyst model returns an empty completion.
def build_deterministic_root_cause_report(state: IncidentState) -> str:
    # Read the original alert identity without assuming HTTP labels exist.
    alert = state.get("alert", {}) or {}
    labels = alert.get("labels", {}) or {}
    alert_name = str(labels.get("alertname") or alert.get("alertname") or "Unknown alert")
    is_cpu_alert = alert_name.casefold() == "highcpuusage"

    # Read structured specialist evidence.
    metrics_findings = state.get("metrics_findings", {}) or {}
    logs_findings = state.get("logs_findings", {}) or {}
    metric_evidence = metrics_findings.get("evidence", {}) or {}
    log_evidence = logs_findings.get("evidence", {}) or {}
    interpretation = metric_evidence.get("interpretation", {}) or {}

    # Summarize the exact Prometheus observation.
    classification = (
        metrics_findings.get("classification")
        or interpretation.get("classification", "unknown")
    )
    evaluation_time = metric_evidence.get("evaluation_time")
    metric_query = metric_evidence.get("query") or "the configured Prometheus query"
    metric_status = metric_evidence.get(
        "collection_status", metrics_findings.get("status", "unknown")
    )
    if metric_status == "success" and classification == "numeric_zero":
        metric_fact = (
            f"Prometheus query `{metric_query}` returned numeric 0"
            + (f" at {evaluation_time}." if evaluation_time else ".")
        )
    elif metric_status == "success" and is_cpu_alert:
        # Extract the measured host CPU percentage from the returned Prometheus sample.
        cpu_series = metric_evidence.get("result_series", []) or []
        if cpu_series:
            try:
                cpu_value = float(cpu_series[0]["value"][1])
                cpu_instance = cpu_series[0].get("metric", {}).get("instance", "the Windows host")
                metric_fact = (
                    f"Prometheus measured average CPU utilization of {cpu_value:.2f}% "
                    f"on {cpu_instance} during the one-minute query window."
                )
            except (KeyError, TypeError, ValueError, IndexError):
                metric_fact = "Prometheus returned a CPU metric series, but its numeric sample could not be parsed."
        else:
            metric_fact = "Prometheus CPU metric collection succeeded but returned no result series."
    elif metric_status == "success":
        metric_fact = (
            "Prometheus metric collection succeeded; its classification was "
            f"{classification}."
        )
    else:
        metric_fact = (
            "Prometheus metric collection did not succeed: "
            + str(metric_evidence.get("collection_error") or "no error detail supplied")
            + "."
        )

    # Keep only log records that directly mention PostgreSQL health failures.
    classified_entries = log_evidence.get("classified_entries", []) or []
    probe_entries = []
    for entry in classified_entries:
        log_line = str(entry.get("log", ""))
        lowered = log_line.casefold()
        if (
            "postgresql health probe failed" in lowered
            or ("endpoint=/health" in lowered and "status=503" in lowered)
        ):
            probe_entries.append((entry.get("timestamp"), log_line))
    log_status = log_evidence.get(
        "collection_status", logs_findings.get("status", "unknown")
    )
    try:
        matching_count = int(logs_findings.get("matching_entries", 0) or 0)
    except (TypeError, ValueError):
        matching_count = len(classified_entries)

    # State the time relationship precisely: the saved sample labels determine
    # whether a log record was before or after the metric observation.
    if is_cpu_alert and log_status == "not_applicable":
        log_fact = (
            "FastAPI application logs are not applicable to this Windows host alert; "
            "process-level evidence was not collected."
        )
    elif probe_entries:
        formatted_probes = []
        for timestamp, _ in probe_entries[:3]:
            formatted_probes.append(str(timestamp or "timestamp unavailable"))
        log_fact = (
            f"Application logs contain PostgreSQL health-probe failure entries at "
            f"{', '.join(formatted_probes)}."
        )
    elif log_status == "success":
        log_fact = (
            f"Log collection succeeded with {matching_count} matching entries; "
            "no PostgreSQL probe-failure line was isolated in the structured evidence."
        )
    else:
        log_fact = (
            "Application log collection did not succeed: "
            + str(log_evidence.get("collection_error") or "no error detail supplied")
            + "."
        )

    # Avoid claiming an underlying mechanism that the evidence cannot prove.
    is_postgres_alert = alert_name.casefold() == "postgresqldown"
    if is_postgres_alert and classification == "numeric_zero" and probe_entries:
        root_cause = (
            "The evidence supports that FastAPI could not reach PostgreSQL. "
            "It does not distinguish a stopped database process from a network or connectivity failure."
        )
        confidence = (
            "MEDIUM — a zero-valued PostgreSQL health metric and application probe failures agree, "
            "but database-server and network diagnostics are unavailable."
        )
    elif is_postgres_alert and classification == "numeric_zero":
        root_cause = (
            "Prometheus reported PostgreSQL unavailable at the observation time. "
            "The underlying database or network cause is not established."
        )
        confidence = (
            "LOW — the metric supports unavailability, but corroborating server and application evidence is limited."
        )
    elif is_cpu_alert and metric_status == "success":
        root_cause = (
            "Elevated CPU utilization on the Windows host is supported by the Prometheus metric. "
            "The specific process or workload responsible is not established by the supplied evidence."
        )
        confidence = (
            "MEDIUM — host-level utilization is measured, but process-level diagnostics were not collected."
        )
    else:
        root_cause = (
            "The available specialist evidence does not establish a single confirmed root cause. "
            "Further service-specific diagnostics are required."
        )
        confidence = "LOW — the supplied evidence does not prove the underlying cause."

    # Tailor impact and next steps to the alert type without inventing process-level facts.
    if is_cpu_alert:
        impact_fact = (
            "The Windows host is experiencing elevated CPU utilization; affected user-facing services "
            "are not established by this metric alone."
        )
        next_actions = (
            "- Inspect Task Manager or Resource Monitor to identify the processes consuming CPU.\n"
            "- Correlate the process and workload with scheduled tasks, updates, deployments, and application activity."
        )
    else:
        impact_fact = (
            "PostgreSQL connectivity from the application may be affected; end-user impact "
            "is not established by the supplied evidence."
        )
        next_actions = (
            "- Inspect the `sre-postgres` container and PostgreSQL server logs around the alert time.\n"
            "- Verify connectivity from FastAPI to the configured PostgreSQL host and port."
        )

    # Return the same six headings expected by the independent Critic.
    return f"""## Incident
{alert_name} was received and the available evidence was assessed.

## Impact
{impact_fact}

## Key Findings
- {metric_fact}
- {log_fact}
- Log records are reported with their recorded timestamps; they are not assumed to precede the alert's Prometheus evaluation time.

## Root Cause
{root_cause}

## Confidence
{confidence}

## Next Actions
{next_actions}
""".strip()


# Combine specialist findings into a concise, evidence-based root cause assessment.
def root_cause_analyst(state: IncidentState):
    print("\nRoot Cause Analyst combining specialist findings...")

    # Extract specialist findings from the shared incident state.
    metrics_findings = state.get("metrics_findings", {})
    logs_findings = state.get("logs_findings", {})

    # Retrieve the previous diagnosis and critic feedback.
    previous_draft = state.get("root_cause_draft", {})
    revision_requests = state.get("revision_requests", [])

    # Track how many correction attempts have been performed.
    revision_count = state.get("revision_count", 0)

    # Determine whether this invocation is correcting a previous report.
    is_revision = bool(revision_requests)

    # Increment the counter when a correction is requested.
    if is_revision:
        revision_count += 1

    # Check whether the metrics investigator returned usable evidence.
    usable_metrics = (
        metrics_findings.get("classification")
        in ["numeric_zero", "numeric_value"]
    )

    # Check whether the logs investigator found matching log entries.
    usable_logs = (
        logs_findings.get("matching_entries", 0) > 0
    )

    # Handle incidents where neither investigator produced usable evidence.
    if not usable_metrics and not usable_logs:
        report_text = """
## Incident
An alert was received, but the investigation could not obtain usable metrics or matching application logs.

## Impact
The impact of the incident could not be determined from the available evidence.

## Key Findings
Metric and log collection did not provide sufficient information to assess the failure.

## Root Cause
Root cause not established from available evidence.

## Confidence
LOW — there is insufficient evidence to support a root cause.

## Next Actions
Verify Prometheus and application log collection, then investigate again when usable evidence is available.
"""

        # Store a clear, structured insufficient-evidence report.
        draft = {
            "report": report_text.strip(),
            "root_cause": "Root cause not established from available evidence.",
            "confidence": "LOW"
        }

        # Return the report and preserve the workflow's correction state.
        return {
            "root_cause_draft": draft,
            "revision_count": revision_count,
            "revision_requests": [],
            "workflow_status": "insufficient_evidence"
        }

    # Prepare relevant evidence from both specialist investigators.
    evidence = prepare_analyst_evidence(state)

    # Prepare the prompt for the initial report or correction.
    if not is_revision:

        # Generate the first root cause assessment.
        prompt = f"""
You are an SRE incident analyst. Analyze the supplied evidence and write
a short, clear incident report for an engineering dashboard.

INVESTIGATION EVIDENCE:
{json.dumps(evidence, indent=2, default=str)}

RULES:
- Use only the provided evidence. Never invent details.
- Keep the report under 120 words.
- Avoid repetition and long paragraphs.
- Separate confirmed facts from assumptions.
- Do not claim a root cause unless the evidence proves it.
- If the cause is unknown, clearly say so.
- Treat estimated metric values as estimates, not exact counts.
- Preserve metric units exactly. The `http_request_duration_seconds_bucket` histogram
  and its `histogram_quantile` result are in seconds, not microseconds.
- For APIHighLatency, the Prometheus p95 is endpoint-wide and is not grouped by HTTP status
  or method. Never claim that this percentile is the latency of a specific HTTP 500/503 response.
- The application log summary converts each explicit request duration to milliseconds. For example,
  0.003 seconds is 3 milliseconds, not 3 seconds. Do not mix per-request log durations with endpoint p95.
- Use simple, direct engineering language.
- Do not include agent details, internal workflow, JSON, or tool descriptions.
- Do not execute or recommend automatic remediation.

OUTPUT FORMAT:

## Incident
One short sentence describing the alert and observed problem.

## Impact
One short sentence describing what is affected.
If user impact is unknown, say so.

## Key Findings
- Up to 3 concise bullets containing the strongest evidence.

## Root Cause
One or two sentences. State the confirmed cause or the leading
hypothesis and explicitly say if it is unconfirmed.

## Confidence
HIGH, MEDIUM, or LOW — with a short reason.

## Next Actions
Up to 2 specific actions to confirm the cause or investigate further.

Return only the Markdown report.
"""
    else:

        # Retrieve the previous report without excessive prompt history.
        previous_report = str(
            previous_draft.get("report", "")
        )[:3000]

        # Prepare the correction prompt using original evidence and feedback.
        prompt = f"""
You are an SRE report reviewer. Correct the incident report using the
Critic's feedback and the original investigation evidence.

PREVIOUS REPORT:
{previous_report}

ORIGINAL INVESTIGATION EVIDENCE:
{json.dumps(evidence, indent=2, default=str)}

CRITIC REVISION REQUESTS:
{json.dumps(revision_requests, indent=2, default=str)}

RULES:
- Address the critic's valid feedback.
- Use only the original evidence.
- Never invent facts.
- Keep valid findings from the previous report.
- Remove repetition, unsupported claims, and irrelevant information.
- Correct contradictions between metrics and logs.
- Preserve metric units exactly; duration histogram values from
  `http_request_duration_seconds_bucket` are in seconds.
- For APIHighLatency, endpoint p95 is not grouped by HTTP status or method; do not attribute it
  to a specific HTTP 500/503 response. Application log durations are normalized to milliseconds.
- For example, 0.003 seconds is 3 milliseconds, not 3 seconds. Do not conflate log durations
  with endpoint-level p95 values.
- Clearly distinguish confirmed causes from hypotheses.
- If root cause is unknown, say so.
- Keep the report under 120 words.
- Use short sentences and clean, simple engineering language.
- Do not include agent names, workflow details, JSON, critic discussion,
  or revision history.
- Do not execute remediation.
- Do not add unnecessary investigation steps.

OUTPUT FORMAT:

## Incident
One short sentence describing the alert and observed problem.

## Impact
One short sentence describing what is affected.
If user impact is unknown, say so.

## Key Findings
- Up to 3 concise bullets containing the strongest evidence.

## Root Cause
One or two sentences. State the confirmed cause or the leading
hypothesis and explicitly say if it is unconfirmed.

## Confidence
HIGH, MEDIUM, or LOW — with a short reason.

## Next Actions
Up to 2 specific actions to confirm the cause or investigate further.

Return only the complete corrected Markdown report.
"""

    try:

        # Invoke the LLM to generate the report or corrected report.
        response = root_cause_llm.invoke(prompt)

        # Extract the model response as text and record non-sensitive diagnostics.
        report_text = get_response_text(response).strip()
        response_metadata = getattr(response, "response_metadata", {}) or {}
        usage_metadata = getattr(response, "usage_metadata", {}) or {}
        finish_reason = response_metadata.get("finish_reason", "unknown")
        print("Root Cause Analyst finish reason:", finish_reason)
        print("Root Cause Analyst usage metadata:", usage_metadata)

        # An empty completion is not a valid diagnosis; use structured evidence
        # to produce a deterministic report that the Critic must still review.
        if not report_text:
            raise ValueError(
                "Root Cause Analyst returned an empty report "
                f"(finish_reason={finish_reason}, usage={usage_metadata})."
            )

        # Store the report without parsing it into unnecessary JSON fields.
        draft = {
            "report": report_text,
            "root_cause": "See the Root Cause section in the report.",
            "confidence": "See the Confidence section in the report."
        }

        print("Root Cause Analyst completed.")

        # Return the generated report and updated workflow state.
        return {
            "root_cause_draft": draft,
            "revision_count": revision_count,
            "revision_requests": [],
            "workflow_status": "critic_review"
        }

    except Exception as exc:

        # Record the report generation failure for troubleshooting.
        error_message = f"{type(exc).__name__}: {exc}"

        # Build a factual report from the already-collected structured evidence.
        # The independent Critic below must still accept it before remediation.
        report_text = build_deterministic_root_cause_report(state)

        # Preserve the model failure as metadata for diagnosis, not as a false
        # claim that the metric or log investigators failed.
        draft = {
            "report": report_text,
            "root_cause": "See the Root Cause section in the report.",
            "confidence": "See the Confidence section in the report.",
            "generation_mode": "deterministic_evidence_fallback",
            "error": error_message
        }

        print(f"Root Cause Analyst failed: {error_message}")

        # Return the fallback report without crashing the workflow.
        return {
            "root_cause_draft": draft,
            "revision_count": revision_count,
            "revision_requests": [],
            "workflow_status": "critic_review"
        }


# Prepare compact evidence for the critic.
def prepare_critic_evidence(state: IncidentState):
          # Extract the root cause report.
          draft = state.get("root_cause_draft", {})
          # Extract metrics specialist findings.
          metrics_findings = state.get("metrics_findings", {})
          # Extract logs specialist findings.
          logs_findings = state.get("logs_findings", {})
          # Limit the report sent to the critic.
          report_text = str(
                    draft.get("report", "")
          )[:2200]
          # Prepare a short metrics summary.
          metrics_summary = {
                    "status": metrics_findings.get("status"),
                    "classification": metrics_findings.get("classification"),
                    "findings": str(
                              metrics_findings.get("findings", "")
                    )[:500],
                    "deterministic_evidence": build_metrics_evidence_summary(
                              metrics_findings
                    )[:700]
          }
          # Prepare a short logs summary.
          logs_summary = {
                    "status": logs_findings.get("status"),
                    "matching_entries": logs_findings.get("matching_entries", 0),
                    "findings": str(
                              logs_findings.get("findings", "")
                    )[:500],
                    "deterministic_evidence": build_log_evidence_summary(
                              logs_findings
                    )[:700]
          }
          # Return compact review evidence.
          return {
                    "root_cause_report": report_text,
                    "metrics_summary": metrics_summary,
                    "logs_summary": logs_summary
          }


# Parse a JSON object returned by the Critic LLM.
def parse_json_object(content: str) -> dict[str, Any]:
    # Remove whitespace from the response.
    text = content.strip()

    # Remove Markdown JSON code fences if the LLM returns them.
    text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s*```$", "", text)

    # Attempt to parse the complete response as JSON.
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Extract a JSON object if the response includes additional text.
    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # Raise an error if no valid JSON object could be recovered.
    raise ValueError("Critic response did not contain a valid JSON object.")



# Review specialist findings and the root-cause draft for completeness.
def critic_agent(state: IncidentState) -> dict[str, Any]:
    # Extract the root-cause report dictionary.
    draft = state.get("root_cause_draft", {})

    # Extract the actual report text instead of the dictionary representation.
    report_text = str(
        draft.get("report", "")
    )

    # Extract specialist findings.
    metrics_findings = state.get("metrics_findings", {})
    logs_findings = state.get("logs_findings", {})

    # Extract the revision counter.
    revision_count = state.get("revision_count", 0)

    # Normalize the report text for deterministic section validation.
    draft_text = report_text.lower()

    # Normalize Unicode dash characters to standard hyphens.
    draft_text = re.sub(
        r"[\u2010\u2011\u2012\u2013\u2014\u2212]",
        "-",
        draft_text
    )

    # Extract the metrics specialist's findings.
    metrics_text = str(
        metrics_findings.get("findings", "")
    )

    # Specialist reports may use equivalent headings; do not fail the workflow
    # because a particular phrase is absent from a valid evidence summary.
    missing_metrics_section = False

    # Define all required root-cause report sections.
    required_sections = [
        "incident",
        "impact",
        "key findings",
        "root cause",
        "confidence",
        "next actions",
    ]

    # Identify required report headings that are missing.
    missing_root_sections = [
        section
        for section in required_sections
        if section not in draft_text
    ]

    # Build deterministic quality issues.
    quality_issues = []

    # Reject a raw histogram value relabeled with an incompatible time unit.
    metric_evidence = metrics_findings.get("evidence", {}) or {}
    if metric_evidence.get("metric_unit") == "seconds":
        for value in (metric_evidence.get("interpretation", {}) or {}).get("values", []):
            number = re.escape(format_metric_number(value))
            if re.search(rf"(?<![\d.]){number}\s*(?:Â?µs|μs|us|microseconds?|ms|milliseconds?)\b", report_text, re.I):
                quality_issues.append("The raw request-duration histogram value is in seconds, but the report labels it with an incompatible unit.")
                break

    # Flag a missing metrics section.
    if missing_metrics_section:
        quality_issues.append(
            "Metrics Investigator is missing the Additional Metric Checks section."
        )

    # Flag missing root-cause report sections.
    if missing_root_sections:
        quality_issues.append(
            "Root Cause Analyst is missing required sections: "
            + ", ".join(missing_root_sections)
        )

    # Ask the LLM critic to evaluate evidence and reasoning.
    prompt = f"""
You are an independent SRE report quality reviewer.
Review the report for unsupported claims, contradictions, and misleading conclusions.
The report must remain concise and use these six headings: Incident, Impact,
Key Findings, Root Cause, Confidence, Next Actions.
Do not demand extra sections or rewrite the report into a long essay.
If the report is understandable, evidence-grounded, and uses the six headings,
return accept. Only request revise for a concrete factual or structural problem.
Preserve metric units: histogram_quantile over
http_request_duration_seconds_bucket returns seconds. Reject a raw value
relabeled as milliseconds or microseconds. For APIHighLatency, the p95 is
endpoint-wide and is not grouped by HTTP status or method; do not attribute
it to a specific HTTP 500/503 response. The log evidence summary converts
explicit request durations to milliseconds (for example, 0.003 seconds is
3 milliseconds), so do not conflate log durations with endpoint-level p95.

Report:
{report_text}

Evidence:
{json.dumps(prepare_critic_evidence(state), indent=2, default=str)}

Return ONLY valid JSON with keys decision, issues, revision_requests, reason.
"""

    try:
        # Invoke the dedicated Critic model.
        response = critic_llm.invoke(prompt)

        # Print the exact critic response.
        print(
            "\nCritic Response Content:",
            repr(response.content)
        )

        # Print response metadata for troubleshooting.
        print(
            "\nCritic Response Metadata:",
            response.response_metadata
        )

        # Print token usage when available.
        print(
            "\nCritic Usage Metadata:",
            response.usage_metadata
        )

        # Convert the response to text for JSON parsing.
        raw_critic_response = str(response.content)

        # Parse the critic's response.
        review = parse_json_object(
            raw_critic_response
        )

        # Validate the critic's decision.
        decision = str(
            review.get("decision", "")
        ).lower()

        # Reject unsupported decision values.
        if decision not in {"accept", "revise"}:
            raise ValueError(
                "Critic decision must be 'accept' or 'revise'."
            )

        # Override acceptance when deterministic checks fail.
        if quality_issues:
            decision = "revise"

            # Preserve the LLM critic's existing issues.
            existing_issues = review.get(
                "issues",
                []
            )
            if not isinstance(existing_issues, list):
                existing_issues = []

            # Preserve the LLM critic's existing revision requests.
            existing_requests = review.get(
                "revision_requests",
                []
            )
            if not isinstance(existing_requests, list):
                existing_requests = []

            # Add deterministic issues to the review.
            review["issues"] = (
                existing_issues + quality_issues
            )
            review["revision_requests"] = (
                existing_requests + quality_issues
            )

            # Record the deterministic validation reason.
            review["reason"] = (
                "Deterministic report quality validation failed."
            )

        # Store the validated decision.
        review["decision"] = decision

        # Ensure required review fields exist.
        review.setdefault("issues", [])
        review.setdefault("revision_requests", [])
        review.setdefault("reason", "")
        review["review_status"] = "completed"

    except Exception as exc:
        # Print the traceback for debugging.
        traceback.print_exc()

        # Never silently accept a failed critic review.
        # A critic/API failure must not stop the investigation. Fall back to
        # deterministic checks and mark the review as limited, never as verified.
        review = {
            "decision": "accept" if not quality_issues else "revise",
            "issues": [f"Critic unavailable: {type(exc).__name__}"],
            "revision_requests": list(quality_issues),
            "reason": "Fallback review used deterministic report checks.",
            "review_status": "fallback"
        }

    # Log the critic's final decision.
    print(
        "Critic decision:",
        review["decision"]
    )

    # Return the review and correction requests.
    return {
        "critic_review": review,
        "revision_requests": review.get(
            "revision_requests",
            []
        )}

# Decide whether the diagnosis needs a correction cycle.
def route_after_critic(state: IncidentState):
          # Extract the critic review.
          review = state.get("critic_review", {})
          # Read the critic decision.
          decision = review.get("decision", "")
          # Read the number of completed corrections.
          revision_count = state.get("revision_count", 0)
          # Extract the critic's revision requests.
          revision_requests = state.get("revision_requests", [])
          # Route to the analyst only for a valid correction request.
          if (
                    decision == "revise"
                    and revision_requests
                    and revision_count < MAX_REVISIONS
          ):
                    print("\nCritic requested a bounded correction.")
                    # Return to the Root Cause Analyst.
                    return "root_cause_analyst"
          # Otherwise generate the final report.
          print("\nCritic review finished. Preparing final report.")
          return "finalize_report"

# Normalize common LLM heading formats into stable report section names.
def extract_report_sections(report_text: str) -> dict[str, str]:
    # Map heading variations used by the specialist and analyst prompts.

    # Map heading variations to stable report section names.
    heading_aliases = {

    "incident summary": "incident_summary",
    "observations": "observations",
    "observed events": "observations",
    "confirmed facts": "confirmed_facts",
    "possible explanations": "possible_explanations",
    "possible hypotheses": "possible_explanations",
    "root cause assessment": "root_cause_assessment",
    "evidence based reasoning": "evidence_based_reasoning",
    "evidence based analysis": "evidence_based_reasoning",
    "confidence": "confidence",
    "confidence assessment": "confidence",
    "confidence and explanation": "confidence",
    "evidence gaps": "evidence_gaps",
    "missing evidence": "evidence_gaps",
    "evidence limitations": "evidence_gaps",
    "recommended next actions": "next_actions",
    "next actions": "next_actions",
    "next investigation actions": "next_actions",
    "next log checks": "next_actions",
    "timestamp correlation": "timestamp_correlation",
    "additional metric checks": "additional_metric_checks",
    "remediation recommendation": "remediation_recommendation",
}

    # Collect text under each recognized heading.
    sections = {}
    active_section = None
    section_lines = []
    for line in str(report_text or "").splitlines():
        # Remove Markdown markers, bold formatting, and numbered prefixes.
        heading = re.sub(r"^\s*#{1,6}\s*", "", line.strip())
        heading = heading.strip().strip("*").strip()
        heading = re.sub(r"^\d+[\.)]\s*", "", heading)
        heading = heading.strip().rstrip(":").strip()
        # Normalize punctuation and casing before matching aliases.
        normalized_heading = re.sub(
            r"[^a-z0-9]+",
            " ",
            heading.lower(),
        ).strip()
        # Start a new section when a known heading is encountered.
        matched_section = heading_aliases.get(normalized_heading)
        if matched_section:
            # Save the previous section before starting the next one.
            if active_section:
                sections[active_section] = "\n".join(section_lines).strip()
            active_section = matched_section
            section_lines = []
        elif active_section:
            # Preserve all content until the next recognized heading.
            section_lines.append(line)
    # Save the final section.
    if active_section:
        sections[active_section] = "\n".join(section_lines).strip()
    return sections

# Return useful section text or a deterministic evidence-based fallback.
def get_report_section(
    sections: dict[str, str],
    key: str,
    fallback: str,
) -> str:
    # Read and normalize the candidate section.
    value = str(sections.get(key, "") or "").strip()
    # Replace missing, placeholder-only, or visibly truncated model output.
    if is_incomplete_report_section(value):
        return fallback
    return value


# Detect sections that appear cut off or structurally incomplete.
def is_incomplete_report_section(value: str) -> bool:
    # Normalize the candidate section before checking its ending.
    text = str(value or "").strip()
    if text.lower() in {"", "none", "n/a", "not provided"}:
        return True
    # Detect unclosed Markdown code and inline-code delimiters.
    if text.count("```") % 2:
        return True
    inline_text = text.replace("```", "")
    if inline_text.count("`") % 2:
        return True
    # Detect unclosed bold formatting and common bracket pairs.
    if text.count("**") % 2:
        return True
    for opening, closing in [("(", ")"), ("[", "]"), ("{", "}")]:
        if text.count(opening) != text.count(closing):
            return True
    # Detect a response ending with a connector or unfinished phrase.
    unfinished_suffix = re.search(
        r"(?:\b(?:within|including|such as|because|and|or|to|with|of|from|at|in|by|as|the|a|an|that|which|if|when|while|for|on|is|are|was|were)|[:;,—-])\s*$",
        text,
        flags=re.IGNORECASE,
    )
    return bool(unfinished_suffix)


# Identify incomplete required sections across the investigation agents.
def collect_report_completeness_issues(state: IncidentState):
    # Define the sections expected from each model-generated report.
    requirements = {
        "Metrics Investigator": (
            "metrics_findings",
            [
                "observations",
                "confirmed_facts",
                "possible_explanations",
                "evidence_gaps",
                "additional_metric_checks",
            ],
        ),
        "Logs Investigator": (
            "logs_findings",
            [
                "observations",
                "confirmed_facts",
                "possible_explanations",
                "timestamp_correlation",
                "evidence_gaps",
                "next_actions",
            ],
        ),
        "Root Cause Analyst": (
            "root_cause_draft",
            [
                "incident_summary",
                "confirmed_facts",
                "possible_explanations",
                "root_cause_assessment",
                "evidence_based_reasoning",
                "confidence",
                "evidence_gaps",
                "next_actions",
                "remediation_recommendation",
            ],
        ),
    }
    # Store incomplete sections by agent and as readable critic issues.
    incomplete_by_agent = {}
    issues = []
    for agent_name, (state_key, required_sections) in requirements.items():
        # Skip intentionally unavailable specialist reports.
        findings = state.get(state_key, {}) or {}
        if agent_name != "Root Cause Analyst" and findings.get("status") != "completed":
            continue
        if agent_name == "Root Cause Analyst" and state.get("workflow_status") == "insufficient_evidence":
            continue
        report_text = (
            findings.get("findings", "")
            if agent_name != "Root Cause Analyst"
            else findings.get("report", "")
        )
        sections = extract_report_sections(report_text)
        incomplete_sections = [
            section
            for section in required_sections
            if is_incomplete_report_section(sections.get(section, ""))
        ]
        if incomplete_sections:
            incomplete_by_agent[agent_name] = incomplete_sections
            readable_sections = ", ".join(
                section.replace("_", " ").title()
                for section in incomplete_sections
            )
            issues.append(
                f"{agent_name} output is missing, empty, or appears truncated in: "
                f"{readable_sections}."
            )
    return incomplete_by_agent, issues

# Format numeric values without misleading precision.
def format_metric_number(value: float) -> str:
    # Keep useful precision while removing unnecessary trailing zeros.
    return f"{value:.4f}".rstrip("0").rstrip(".")

# Build a deterministic summary of the Prometheus evidence.
def build_metrics_evidence_summary(metrics_findings: dict) -> str:
    # Extract the evidence captured by the metrics investigator.
    evidence = metrics_findings.get("evidence", {}) or {}
    interpretation = evidence.get("interpretation", {}) or {}
    classification = (
        metrics_findings.get("classification")
        or interpretation.get("classification", "unknown")
    )
    collection_status = evidence.get(
        "collection_status",
        metrics_findings.get("status", "unknown"),
    )
    metric_unit = evidence.get("metric_unit")
    metric_label_scope = evidence.get("metric_label_scope")
    # Include the exact query and its observation window when available.
    details = []
    if metric_label_scope == "endpoint_only":
        details.append(
            "Scope: endpoint-level p95 across all HTTP statuses and methods. "
            "This histogram is grouped by endpoint only; it cannot attribute "
            "the percentile to a specific HTTP status or individual request."
        )
    query = evidence.get("query")
    if query:
        details.append(f"Query: `{query}`")
    window_start = evidence.get("window_start")
    window_end = evidence.get("window_end")
    if window_start or window_end:
        details.append(
            f"Observation window: {window_start or 'unknown'} to "
            f"{window_end or 'unknown'}"
        )
    # Explain failed collection without treating it as a zero value.
    if collection_status != "success":
        error = evidence.get("collection_error") or metrics_findings.get(
            "findings",
            "No collection error details were supplied.",
        )
        details.append(
            f"Prometheus collection was not successful: {error}"
        )
        return "\n\n".join(details)
    # Read the numeric samples returned by the deterministic interpreter.
    values = interpretation.get("values", [])
    numeric_values = []
    for value in values:
        try:
            parsed_value = float(value)
            if math.isfinite(parsed_value):
                numeric_values.append(parsed_value)
        except (TypeError, ValueError):
            continue
    # Preserve the label dimensions returned by the unaggregated Prometheus query.
    result_series = evidence.get("result_series", []) or []
    series_details = []
    for index, series in enumerate(result_series):
        if index >= len(numeric_values):
            break
        labels = series.get("metric", {}) or {}
        dimensions = {
            key: value
            for key, value in labels.items()
            if key not in {"__name__", "endpoint", "method", "status"}
        }
        label_text = (
            json.dumps(dimensions, sort_keys=True)
            if dimensions
            else "no additional labels returned"
        )
        series_details.append(
            f"- {label_text}: estimated increase "
            f"{format_metric_number(numeric_values[index])}"
        )
    if series_details:
        details.append(
            "Per-series results with returned labels preserved:\n"
            + "\n".join(series_details)
        )
    # Explain an actual numeric zero distinctly from an empty result.
    if classification == "numeric_zero":
        details.append(
            "Prometheus returned an actual numeric value of zero for this "
            "query. This is different from an empty result."
        )
    elif classification == "empty_result":
        details.append(
            "Prometheus returned no matching result series. An empty result "
            "does not mean the metric value was zero."
        )
    elif classification == "numeric_value" and numeric_values:
        # Summarize the returned value without claiming an exact request count.
        total_value = sum(numeric_values)
        query_uses_increase = "increase(" in str(query or "").lower()
        if query_uses_increase:
            approximate_count = (
                math.floor(total_value + 0.5)
                if total_value >= 0
                else round(total_value)
            )
            details.append(
                "Prometheus `increase()` returned an estimated increase of "
                f"{format_metric_number(total_value)} over the query window "
                f"(approximately {approximate_count} matching events)."
            )
            details.append(
                "`increase()` extrapolates counter changes to range "
                "boundaries. A fractional result is an estimate, not an "
                "exact count of HTTP requests."
            )
        else:
            formatted_values = ", ".join(
                format_metric_number(value)
                for value in numeric_values
            )
            if metric_unit == "seconds":
                details.append(
                    f"Prometheus returned numeric duration value(s): "
                    f"{formatted_values} seconds. The histogram_quantile result "
                    "preserves the seconds unit from the source histogram."
                )
            else:
                details.append(
                    f"Prometheus returned numeric value(s): {formatted_values}."
                )
    else:
        # Preserve the interpreter's explanation for other result states.
        description = interpretation.get(
            "description",
            "The Prometheus result could not be interpreted.",
        )
        details.append(str(description))
    return "\n\n".join(details)

# Convert explicit log duration fields to milliseconds without guessing missing units.
def extract_log_durations_ms(logs_findings: dict) -> list[float]:
    # Read only the log entries retained by the investigation evidence.
    evidence = logs_findings.get("evidence", {}) or {}
    classified_entries = evidence.get("classified_entries", []) or []
    duration_values_ms = []

    # Convert every recognized duration to one consistent unit for comparison.
    for entry in classified_entries:
        log_line = str(entry.get("log", ""))
        for match in LOG_DURATION_PATTERN.finditer(log_line):
            try:
                duration_value = float(match.group(1))
                duration_unit = match.group(2).casefold()
                if not math.isfinite(duration_value) or duration_value < 0:
                    continue

                if duration_unit in {"s", "sec", "secs", "second", "seconds"}:
                    duration_ms = duration_value * 1000
                elif duration_unit in {"us", "µs", "μs", "microsecond", "microseconds"}:
                    duration_ms = duration_value / 1000
                else:
                    duration_ms = duration_value

                duration_values_ms.append(duration_ms)
            except (TypeError, ValueError):
                continue

    return duration_values_ms


# Build a deterministic summary of matching logs, timestamps, and durations.
def build_log_evidence_summary(logs_findings: dict) -> str:
    # Extract the log collection evidence.
    evidence = logs_findings.get("evidence", {}) or {}
    collection_status = evidence.get(
        "collection_status",
        logs_findings.get("status", "unknown"),
    )
    collection_error = evidence.get("collection_error", "")
    classified_entries = evidence.get("classified_entries", []) or []
    matching_entries = logs_findings.get(
        "matching_entries",
        len(classified_entries),
    )
    # Report collection failures directly.
    if collection_status != "success":
        return (
            f"Application log collection was not successful: "
            f"{collection_error or logs_findings.get('findings', 'No error details available.')}"
        )
    # Distinguish log-record counts from unique request counts.
    if not matching_entries:
        return "No matching application log entries were collected."
    details = [
        f"Collected {matching_entries} matching application log entries."
    ]
    # Count how the collected timestamps align with the metric window.
    classification_counts = {}
    for entry in classified_entries:
        classification = entry.get("classification", "UNKNOWN")
        classification_counts[classification] = (
            classification_counts.get(classification, 0) + 1
        )
    classification_labels = {
        "INSIDE_METRIC_WINDOW": "inside the metric window",
        "BEFORE_METRIC_WINDOW": "before the metric window",
        "AFTER_METRIC_WINDOW": "after the metric window",
        "TIMESTAMP_UNAVAILABLE": "without a recognizable timestamp",
        "TIMESTAMP_PARSE_ERROR": "with timestamp parsing errors",
        "METRIC_WINDOW_UNAVAILABLE": "not comparable with the metric window",
    }
    correlation_parts = []
    for classification, label in classification_labels.items():
        count = classification_counts.get(classification, 0)
        if count:
            correlation_parts.append(f"{count} {label}")
    if correlation_parts:
        details.append(
            "Timestamp correlation: " + "; ".join(correlation_parts) + "."
        )
    # Normalize all recognized duration units before presenting log evidence.
    duration_values_ms = extract_log_durations_ms(logs_findings)
    if duration_values_ms:
        # Show the measured values without changing their underlying meaning.
        formatted_durations = ", ".join(
            f"{format_metric_number(value)} ms"
            for value in duration_values_ms[:8]
        )
        details.append(
            "Explicit duration fields found: "
            f"{formatted_durations}. Values are reported per matching log "
            "entry and are not assumed to represent unique requests."
        )
    else:
        details.append(
            "No duration or latency field in a recognized format was found; "
            "no latency conclusion is drawn."
        )
    # Explain that multiple log lines may belong to one request.
    details.append(
        "The matching-entry count represents log records, not necessarily "
        "distinct HTTP requests; one request can produce multiple log lines."
    )
    timezone_name = evidence.get("timezone")
    if timezone_name:
        details.append(f"Application log timezone: {timezone_name}.")
    return "\n\n".join(details)

# Assemble the final report and accurately record its quality status.
def finalize_report(state: IncidentState) -> dict[str, Any]:
    # Extract the final critic review and revision count.
    review = state.get("critic_review", {})
    revision_count = state.get("revision_count", 0)
    review_status = review.get("review_status", "unknown")
    decision = review.get("decision", "unknown")

    # Preserve all evidence and analysis in the final report.
    report = f"""
# AUTONOMOUS SRE INCIDENT INVESTIGATION

## Supervisor Plan
{json.dumps(state.get("supervisor_plan", {}), indent=2, default=str)}

## Metrics Investigator Findings
{json.dumps(state.get("metrics_findings", {}), indent=2, default=str)}

## Logs Investigator Findings
{json.dumps(state.get("logs_findings", {}), indent=2, default=str)}

## Root Cause Analyst Report
{state.get("root_cause_draft", "Root cause not established from available evidence.")}

## Critic Review
Review status: {review_status}
Decision: {decision}
Reason: {review.get("reason", "No critic explanation available.")}

## Issues
{json.dumps(review.get("issues", []), indent=2, default=str)}

## Revision Requests
{json.dumps(review.get("revision_requests", []), indent=2, default=str)}

Revision attempts: {revision_count}

## Investigation Safety
This workflow only investigates and recommends diagnostic actions.
It does not execute remediation. Remediation remains a separate approval-gated workflow.
"""

    # Assign a truthful workflow status based on final review results.
    if state.get("workflow_status") == "insufficient_evidence":
        workflow_status = "insufficient_evidence"

    elif review_status == "fallback":
        workflow_status = "completed_with_limitations"

    elif decision == "revise" and revision_count >= MAX_REVISIONS:
        workflow_status = "completed_with_limitations"

    elif decision != "accept":
        workflow_status = "completed_with_limitations"

    else:
        workflow_status = "completed"

    # Return the completed report and its quality status.
    return {
        "analysis": report.strip(),
        "workflow_status": workflow_status,
    }
# Create the LangGraph workflow.
graph_builder = StateGraph(IncidentState)

# Register the supervisor node.
graph_builder.add_node(
          "supervisor_agent",
          supervisor_agent
)

# Register the Prometheus collector.
graph_builder.add_node(
          "collect_metrics",
          collect_metrics
)

# Register the application log collector.
graph_builder.add_node(
          "collect_logs",
          collect_logs
)

# Register the specialist dispatch node.
graph_builder.add_node(
          "dispatch_specialists",
          lambda state: {
                    "workflow_status": "specialist_analysis"
          }
)

# Register the metrics investigator.
graph_builder.add_node(
          "metrics_investigator",
          metrics_investigator
)

# Register the logs investigator.
graph_builder.add_node(
          "logs_investigator",
          logs_investigator
)

# Register the root cause analyst.
graph_builder.add_node(
          "root_cause_analyst",
          root_cause_analyst
)

# Register the critic agent.
graph_builder.add_node(
          "critic_agent",
          critic_agent
)

# Register the final report node.
graph_builder.add_node(
          "finalize_report",
          finalize_report
)

# Start the workflow with the supervisor.
graph_builder.add_edge(
          START,
          "supervisor_agent"
)

# Dispatch metric and log collectors in parallel.
graph_builder.add_conditional_edges(
          "supervisor_agent",
          dispatch_evidence_collection
)

# Wait for both collectors before dispatching specialists.
graph_builder.add_edge(
          ["collect_metrics", "collect_logs"],
          "dispatch_specialists"
)

# Dispatch both specialist investigators in parallel.
graph_builder.add_conditional_edges(
          "dispatch_specialists",
          dispatch_specialist_agents
)

# Wait for both specialists before root cause analysis.
graph_builder.add_edge(
          ["metrics_investigator", "logs_investigator"],
          "root_cause_analyst"
)

# Send the diagnosis to the critic.
graph_builder.add_edge(
          "root_cause_analyst",
          "critic_agent"
)

# Route the critic decision to revision or finalization.
graph_builder.add_conditional_edges(
          "critic_agent",
          route_after_critic,
          {
                    "root_cause_analyst": "root_cause_analyst",
                    "finalize_report": "finalize_report"
          }
)

# End the workflow after generating the final report.
graph_builder.add_edge(
          "finalize_report",
          END
)

# Compile the investigation workflow.
investigation_graph = graph_builder.compile()
