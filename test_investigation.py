# Create one temporary runtime workspace before importing application modules.
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

_TEST_WORKSPACE = os.environ.get("SRE_PYTEST_WORKSPACE")
if not _TEST_WORKSPACE or not Path(_TEST_WORKSPACE).is_dir():
    _TEST_WORKSPACE = tempfile.mkdtemp(prefix="sre-pytest-")
    os.environ["SRE_PYTEST_WORKSPACE"] = _TEST_WORKSPACE

    def _cleanup_sre_pytest_workspace():
        # Close the persistent LangGraph checkpoint connection before deleting its folder.
        remediation_module = sys.modules.get("remediation_graph")
        if remediation_module is not None:
            checkpoint_connection = getattr(
                remediation_module, "checkpoint_connection", None
            )
            if checkpoint_connection is not None:
                try:
                    checkpoint_connection.close()
                except Exception:
                    pass

        # Close application log handlers so Windows can remove the temporary log file.
        app_module = sys.modules.get("app")
        if app_module is not None:
            app_logger = getattr(app_module, "logger", None)
            if app_logger is not None:
                for handler in list(app_logger.handlers):
                    try:
                        handler.flush()
                        handler.close()
                    except Exception:
                        pass
                    app_logger.removeHandler(handler)

        # Remove only the temporary test workspace, never project runtime files.
        shutil.rmtree(_TEST_WORKSPACE, ignore_errors=True)

    atexit.register(_cleanup_sre_pytest_workspace)

# Point both application modules at the same temporary incident database.
os.environ["SRE_DATABASE_PATH"] = str(Path(_TEST_WORKSPACE) / "incidents.sqlite3")
os.environ["SRE_CHECKPOINT_DB_PATH"] = str(
    Path(_TEST_WORKSPACE) / "remediation-checkpoints.sqlite3"
)
os.environ["SRE_LOG_FILE"] = str(Path(_TEST_WORKSPACE) / "app.log")

# Investigation tests use fake LLMs and must never make an external model call.
os.environ.setdefault("GROQ_API_KEY", "pytest-no-network-placeholder")

# Import pytest for test assertions.
import pytest

# Import the investigation graph.
from investigation_graph import investigation_graph


# Verify that the investigation graph is compiled and available.
def test_investigation_graph_is_compiled():

    # Ensure the graph object exists.
    assert investigation_graph is not None

    # Ensure the graph exposes an invoke method.
    assert callable(getattr(investigation_graph, "invoke", None))

# Verify that APIHighLatency investigations query the p95 request-duration histogram.
from unittest.mock import patch

import investigation_graph as sre


class FakePrometheusResponse:
    # Simulate a successful instant-query response from Prometheus.
    def raise_for_status(self):
        return None

    def json(self):
        return {
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {"endpoint": "/test-latency"},
                        "value": ["1790000000", "1.5"],
                    }
                ],
            },
        }


def test_api_latency_alert_queries_p95_histogram():
    # Mock Prometheus so this unit test does not require a running server.
    with patch.object(
        sre.requests, "get", return_value=FakePrometheusResponse()
    ) as mock_get:
        result = sre.collect_metrics({
            "alert": {
                "labels": {
                    "alertname": "APIHighLatency",
                    "endpoint": "/test-latency",
                },
                "startsAt": "2026-12-09T10:00:00Z",
            }
        })

    # Confirm that collection succeeded and the expected histogram was queried.
    assert result["metrics_status"] == "success"
    assert result["metrics"]["metric_name"] == "http_request_duration_seconds_bucket"
    assert result["metrics"]["metric_unit"] == "seconds"
    assert "histogram_quantile(0.95" in result["metrics"]["query"]
    assert "http_request_duration_seconds_bucket" in result["metrics"]["query"]
    assert 'endpoint="/test-latency"' in result["metrics"]["query"]
    assert mock_get.call_count == 1


# Verify HighCPUUsage investigations query the same host CPU calculation as Prometheus alerts.
def test_high_cpu_alert_queries_windows_exporter_metrics():
    # Mock the Prometheus API so the test does not need a live host exporter.
    with patch.object(
        sre.requests, "get", return_value=FakePrometheusResponse()
    ) as mock_get:
        result = sre.collect_metrics({
            "alert": {
                "labels": {
                    "alertname": "HighCPUUsage",
                    "instance": "host.docker.internal:9182",
                },
                "startsAt": "2026-12-10T10:00:00Z",
            }
        })

    # Confirm successful evidence collection and the expected processor-utilization formula.
    assert result["metrics_status"] == "success"
    assert "windows_cpu_processor_utility_total" in result["metrics"]["query"]
    assert "windows_cpu_processor_rtc_total" in result["metrics"]["query"]
    assert 'instance="host.docker.internal:9182"' in result["metrics"]["query"]
    assert result["metrics"]["range"] == "1m"
    assert mock_get.call_count == 1


# Host CPU incidents should not be misclassified as missing FastAPI application logs.
def test_high_cpu_alert_marks_application_logs_not_applicable():
    result = sre.collect_logs({
        "alert": {
            "labels": {
                "alertname": "HighCPUUsage",
                "instance": "host.docker.internal:9182",
            }
        }
    })

    assert result["logs_status"] == "not_applicable"
    assert result["logs"] == []
    assert "Windows host CPU alert" in result["logs_error"]

def test_latest_investigation_endpoint_uses_isolated_database():
    # Configure non-production tokens before importing the API module.
    os.environ.setdefault("SRE_API_TOKEN", "pytest-local-token")
    os.environ.setdefault("ALERTMANAGER_WEBHOOK_TOKEN", "pytest-webhook-token")

    # Import the app only after the temporary database and log paths are configured.
    from fastapi.testclient import TestClient
    import app as api

    # Verify the imported application is not connected to the project's production DB.
    expected_database = Path(os.environ["SRE_DATABASE_PATH"]).resolve()
    assert api.DATABASE_PATH.resolve() == expected_database
    assert expected_database.parent == Path(
        os.environ["SRE_PYTEST_WORKSPACE"]
    ).resolve()

    # Simulate stale persisted CPU state and verify startup clears it.
    api.set_simulated_cpu_load_active(True)

    # Prevent this lifecycle test from depending on a real PostgreSQL service.
    with patch.object(api, "refresh_postgres_health"):
        with TestClient(api.app) as client:
            # Startup should clear stale CPU state and launch one monitor thread.
            assert api.is_simulated_cpu_load_active() is False
            monitor_thread = api.POSTGRES_MONITOR_THREAD
            assert monitor_thread is not None
            assert monitor_thread.is_alive()
            assert not api.POSTGRES_MONITOR_STOP.is_set()

            # Repeated start requests must reuse the active monitor, not create another thread.
            assert api.start_postgres_health_monitor() is monitor_thread

            # Verify unauthenticated access is rejected before sending the valid token.
            unauthorized_response = client.get("/investigations/latest")
            assert unauthorized_response.status_code == 401

            # Verify the same request succeeds with the configured operator token.
            response = client.get(
                "/investigations/latest",
                headers={"Authorization": f"Bearer {api.SRE_API_TOKEN}"},
            )

            # Verify Alertmanager webhooks reject missing credentials and accept the webhook token.
            unauthorized_alert = client.post("/alerts", json={"alerts": []})
            assert unauthorized_alert.status_code == 401
            accepted_alert = client.post(
                "/alerts",
                json={"alerts": []},
                headers={"Authorization": f"Bearer {api.ALERTMANAGER_WEBHOOK_TOKEN}"},
            )
            assert accepted_alert.status_code == 200

        # Exiting TestClient must stop and join the monitor thread.
        assert api.POSTGRES_MONITOR_STOP.is_set()
        assert not monitor_thread.is_alive()
        assert api.POSTGRES_MONITOR_THREAD is None

    # A brand-new temporary database should return the API's documented waiting state.
    assert response.status_code == 200
    assert response.json()["status"] == "Waiting"
    assert response.json()["investigation_status"] == "Waiting"
    assert response.json()["incident_id"] is None


def test_critic_rejects_request_latency_value_with_wrong_unit():
    # A raw histogram sample is in seconds, even if the LLM Critic accepts it.
    from types import SimpleNamespace

    metrics = {
        "status": "completed", "classification": "numeric_value",
        "evidence": {
            "collection_status": "success", "metric_unit": "seconds",
            "metric_name": "http_request_duration_seconds_bucket",
            "query": "histogram_quantile(0.95, http_request_duration_seconds_bucket)",
            "interpretation": {"values": [7.1875]},
        },
    }
    report = """## Incident
High latency on /health.
## Impact
Health checks were slow.
## Key Findings
P95 was 7.1875 microseconds.
## Root Cause
Cause unconfirmed.
## Confidence
LOW.
## Next Actions
Review the latency evidence."""
    accepted = SimpleNamespace(
        content='{"decision":"accept","issues":[],"revision_requests":[],"reason":"OK"}',
        response_metadata={}, usage_metadata={},
    )
    # Patch the module-level model reference; ChatGroq is a Pydantic model
    # and does not allow replacing its bound invoke method on the instance.
    fake_critic = SimpleNamespace(invoke=lambda prompt: accepted)
    with patch.object(sre, "critic_llm", fake_critic):
        result = sre.critic_agent({
            "root_cause_draft": {"report": report},
            "metrics_findings": metrics,
            "logs_findings": {"status": "completed", "matching_entries": 0,
                              "evidence": {"collection_status": "success"}},
        })

    assert "7.1875 seconds" in sre.build_metrics_evidence_summary(metrics)
    assert result["critic_review"]["decision"] == "revise"
    assert any("incompatible unit" in issue for issue in result["critic_review"]["issues"])

# Keep PostgreSQL health-check latency out of the general API latency alert.
def test_api_latency_alert_excludes_health_check_endpoints():
    # Read the existing Prometheus rule file without requiring a live server.
    alert_rules = Path(__file__).with_name("alert_rules.yml").read_text(encoding="utf-8")

    # Ensure both the histogram and observation-count selectors apply the same exclusion.
    assert alert_rules.count('endpoint!~"/health/?$"') == 2


# Endpoint-level p95 evidence must never be presented as status-specific latency.
def test_api_latency_metrics_mark_endpoint_only_scope_and_explain_it():
    # Mock Prometheus so the test does not need a running server.
    with patch.object(
        sre.requests, "get", return_value=FakePrometheusResponse()
    ):
        result = sre.collect_metrics({
            "alert": {
                "labels": {
                    "alertname": "APIHighLatency",
                    "endpoint": "/health",
                },
                "startsAt": "2026-12-15T10:00:00Z",
            }
        })

    # Assert the exact label scope used by the histogram query.
    assert result["metrics"]["metric_label_scope"] == "endpoint_only"

    # Ensure the deterministic evidence summary explains its limitation.
    summary = sre.build_metrics_evidence_summary({
        "status": "completed",
        "evidence": {
            "collection_status": "success",
            "metric_unit": "seconds",
            "metric_label_scope": "endpoint_only",
            "metric_name": "http_request_duration_seconds_bucket",
            "query": result["metrics"]["query"],
            "interpretation": {"classification": "numeric_value", "values": [1.25]},
            "result_series": [{"metric": {"endpoint": "/health"}}],
        },
    })
    assert "endpoint-level p95" in summary
    assert "cannot attribute" in summary
    assert "HTTP status" in summary


# Explicit log durations must be normalized to milliseconds without a factor-of-1000 error.
def test_log_duration_normalization_uses_consistent_milliseconds():
    findings = {
        "status": "completed",
        "matching_entries": 3,
        "evidence": {
            "collection_status": "success",
            "classified_entries": [
                {"classification": "INSIDE_METRIC_WINDOW", "log": "duration=0.0030s"},
                {"classification": "INSIDE_METRIC_WINDOW", "log": "duration=3ms"},
                {"classification": "INSIDE_METRIC_WINDOW", "log": "duration=3000us"},
            ],
        },
    }

    # All three representations describe three milliseconds.
    assert sre.extract_log_durations_ms(findings) == [3.0, 3.0, 3.0]
    summary = sre.build_log_evidence_summary(findings)
    assert "3 ms" in summary
    assert "3000 ms" not in summary

