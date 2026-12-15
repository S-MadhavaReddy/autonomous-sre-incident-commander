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

# Test the safe proposal policy for PostgreSQL and ApplicationHTTP500 incidents.
import unittest

from remediation_graph import (
    build_remediation_proposal,
    is_test_error_alert_status_eligible,
)


class RemediationProposalTests(unittest.TestCase):

    # A live PostgreSQLDown outage with all backend checks passing is executable.
    def test_postgres_down_and_eligible_proposes_restart(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "PostgreSQLDown",
                "is_postgres_alert": True,
                "alert_status": "Firing",
                "postgres_available": False,
                "eligible_for_remediation": True,
                "endpoint": "/api/orders",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "restart_postgres_container")
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])

    # Restore the former ApplicationHTTP500 /api/orders database-recovery path.
    def test_orders_http500_with_postgres_down_proposes_restart(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "is_postgres_alert": False,
                "is_orders_http500": True,
                "alert_status": "Firing",
                "postgres_available": False,
                "eligible_for_remediation": True,
                "endpoint": "/api/orders",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "restart_postgres_container")
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])

    # Never restart PostgreSQL for /api/orders HTTP500 when the DB is healthy.
    def test_orders_http500_with_healthy_postgres_stays_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "is_postgres_alert": False,
                "alert_status": "Firing",
                "postgres_available": True,
                "eligible_for_remediation": False,
                "endpoint": "/api/orders",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # The controlled /test-error endpoint is an application-only fault.
    def test_test_error_http500_stays_manual_even_if_postgres_is_down(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "is_postgres_alert": False,
                "alert_status": "Firing",
                "postgres_available": False,
                "eligible_for_remediation": False,
                "endpoint": "/test-error",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # The dedicated test-fault policy accepts only active or already-cleared alert episodes.
    def test_test_error_alert_status_policy(self):
        self.assertTrue(is_test_error_alert_status_eligible("Firing"))
        self.assertTrue(is_test_error_alert_status_eligible("Cleared"))
        for status in ("Pending", "Inactive", "Unknown", "", None):
            with self.subTest(status=status):
                self.assertFalse(is_test_error_alert_status_eligible(status))

    # An active controlled fault remains eligible while its alert is firing.
    def test_test_error_active_fault_with_firing_alert_proposes_fixed_action(self):
        from remediation_graph import TEST_ERROR_ACTION

        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "endpoint": "/test-error",
                "eligible_for_test_error_remediation": True,
                "test_fault_active": True,
                "alert_status": "Firing",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], TEST_ERROR_ACTION)
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])

    # A cleared Prometheus lookback alert must not strand an active simulated fault.
    def test_test_error_active_fault_with_cleared_alert_proposes_fixed_action(self):
        from remediation_graph import TEST_ERROR_ACTION

        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "endpoint": "/test-error",
                "eligible_for_test_error_remediation": True,
                "test_fault_active": True,
                "alert_status": "Cleared",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], TEST_ERROR_ACTION)
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])
        self.assertIn("cleared", proposal["reason"].casefold())

    # A cleared alert alone is insufficient when the controlled fault is no longer active.
    def test_test_error_inactive_fault_with_cleared_alert_stays_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "ApplicationHTTP500",
                "endpoint": "/test-error",
                "eligible_for_test_error_remediation": False,
                "test_fault_active": False,
                "alert_status": "Cleared",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # The Remediation Safety Critic accepts the narrowly scoped cleared-alert cleanup.
    def test_test_error_critic_accepts_cleared_alert_for_active_fault(self):
        from remediation_graph import TEST_ERROR_ACTION, critic_validate_proposal

        context = {
            "is_test_error": True,
            "endpoint": "/test-error",
            "alert_name": "ApplicationHTTP500",
            "eligible_for_test_error_remediation": True,
            "test_fault_active": True,
            "alert_status": "Cleared",
        }
        result = critic_validate_proposal({
            "incident_context": context,
            "remediation_proposal": {
                "action": TEST_ERROR_ACTION,
                "execution_supported": True,
                "requires_approval": True,
            },
        })
        self.assertEqual(result["proposal_critic_review"]["decision"], "accept")

    # The Critic must reject a cleared alert when the persisted simulated fault is inactive.
    def test_test_error_critic_rejects_inactive_fault_even_when_alert_cleared(self):
        from remediation_graph import TEST_ERROR_ACTION, critic_validate_proposal

        context = {
            "is_test_error": True,
            "endpoint": "/test-error",
            "alert_name": "ApplicationHTTP500",
            "eligible_for_test_error_remediation": False,
            "test_fault_active": False,
            "alert_status": "Cleared",
        }
        with self.assertRaises(ValueError):
            critic_validate_proposal({
                "incident_context": context,
                "remediation_proposal": {
                    "action": TEST_ERROR_ACTION,
                    "execution_supported": True,
                    "requires_approval": True,
                },
            })

    # A healthy database must never receive an automatic restart proposal.
    def test_postgres_alert_but_database_healthy_is_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "PostgreSQLDown",
                "is_postgres_alert": True,
                "alert_status": "Firing",
                "postgres_available": True,
                "eligible_for_remediation": False,
                "endpoint": "/api/orders",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # Missing backend eligibility guards must keep an outage proposal manual.
    def test_postgres_down_but_not_eligible_is_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "PostgreSQLDown",
                "is_postgres_alert": True,
                "alert_status": "Firing",
                "postgres_available": False,
                "eligible_for_remediation": False,
                "endpoint": "/api/orders",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])


    # Only the dedicated active API latency simulation may receive the fixed disable action.
    def test_api_latency_simulation_proposes_approved_fixed_action(self):
        from remediation_graph import API_LATENCY_ACTION

        proposal = build_remediation_proposal(
            {
                "alert_name": "APIHighLatency",
                "is_api_latency_alert": True,
                "eligible_for_api_latency_remediation": True,
                "simulated_api_latency_active": True,
                "alert_status": "Firing",
                "endpoint": "/test-latency",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], API_LATENCY_ACTION)
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])

    # Real or non-simulated latency incidents must remain diagnostic-only.
    def test_non_simulated_api_latency_stays_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "APIHighLatency",
                "is_api_latency_alert": True,
                "eligible_for_api_latency_remediation": False,
                "simulated_api_latency_active": False,
                "alert_status": "Firing",
                "endpoint": "/test-latency",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # The safety Critic accepts only the exact active, simulated API-latency case.
    def test_api_latency_critic_accepts_only_eligible_context(self):
        from remediation_graph import API_LATENCY_ACTION, critic_validate_proposal

        valid_context = {
            "is_api_latency_alert": True,
            "endpoint": "/test-latency",
            "alert_name": "APIHighLatency",
            "eligible_for_api_latency_remediation": True,
            "simulated_api_latency_active": True,
            "alert_status": "Firing",
        }
        result = critic_validate_proposal({
            "incident_context": valid_context,
            "remediation_proposal": {
                "action": API_LATENCY_ACTION,
                "execution_supported": True,
                "requires_approval": True,
            },
        })
        self.assertEqual(result["proposal_critic_review"]["decision"], "accept")

        invalid_context = dict(valid_context, endpoint="/api/orders")
        with self.assertRaises(ValueError):
            critic_validate_proposal({
                "incident_context": invalid_context,
                "remediation_proposal": {
                    "action": API_LATENCY_ACTION,
                    "execution_supported": True,
                    "requires_approval": True,
                },
            })

    # The controlled HighCPUUsage simulation may be stopped only through approval-gated remediation.
    def test_high_cpu_simulation_proposes_fixed_stop_action(self):
        from remediation_graph import CPU_LOAD_ACTION

        proposal = build_remediation_proposal(
            {
                "alert_name": "HighCPUUsage",
                "is_high_cpu_alert": True,
                "eligible_for_cpu_remediation": True,
                "simulated_cpu_load_active": True,
                "alert_status": "Firing",
                "endpoint": "host.docker.internal:9182",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], CPU_LOAD_ACTION)
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])

    # A cleared HighCPUUsage episode may use the idempotent stop action after its watchdog expired.
    def test_high_cpu_simulation_already_stopped_after_alert_cleared(self):
        from remediation_graph import CPU_LOAD_ACTION

        proposal = build_remediation_proposal(
            {
                "alert_name": "HighCPUUsage",
                "is_high_cpu_alert": True,
                "eligible_for_cpu_remediation": True,
                "simulated_cpu_load_active": False,
                "cpu_simulation_already_stopped": True,
                "alert_status": "Cleared",
                "endpoint": "host.docker.internal:9182",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], CPU_LOAD_ACTION)
        self.assertTrue(proposal["execution_supported"])
        self.assertTrue(proposal["requires_approval"])
        self.assertIn("already stopped", proposal["description"])

    # A real host CPU incident must never terminate arbitrary operating-system processes.
    def test_real_high_cpu_incident_stays_manual(self):
        proposal = build_remediation_proposal(
            {
                "alert_name": "HighCPUUsage",
                "is_high_cpu_alert": True,
                "eligible_for_cpu_remediation": False,
                "simulated_cpu_load_active": False,
                "alert_status": "Firing",
                "endpoint": "host.docker.internal:9182",
            },
            "Decision: accept",
        )
        self.assertEqual(proposal["action"], "manual_diagnostic_review")
        self.assertFalse(proposal["execution_supported"])

    # The safety Critic must reject the CPU action unless every backend guard is true.
    def test_high_cpu_critic_accepts_only_active_simulation_context(self):
        from remediation_graph import CPU_LOAD_ACTION, critic_validate_proposal

        valid_context = {
            "is_high_cpu_alert": True,
            "endpoint": "host.docker.internal:9182",
            "alert_name": "HighCPUUsage",
            "eligible_for_cpu_remediation": True,
            "simulated_cpu_load_active": True,
            "alert_status": "Firing",
        }
        result = critic_validate_proposal({
            "incident_context": valid_context,
            "remediation_proposal": {
                "action": CPU_LOAD_ACTION,
                "execution_supported": True,
                "requires_approval": True,
            },
        })
        self.assertEqual(result["proposal_critic_review"]["decision"], "accept")

        # A naturally stopped simulation is accepted only when the same alert is cleared.
        already_stopped_context = dict(
            valid_context,
            simulated_cpu_load_active=False,
            cpu_simulation_already_stopped=True,
            alert_status="Cleared",
        )
        already_stopped_result = critic_validate_proposal({
            "incident_context": already_stopped_context,
            "remediation_proposal": {
                "action": CPU_LOAD_ACTION,
                "execution_supported": True,
                "requires_approval": True,
            },
        })
        self.assertEqual(already_stopped_result["proposal_critic_review"]["decision"], "accept")

        # An inactive simulation with a still-firing alert remains ineligible.
        invalid_context = dict(
            valid_context,
            simulated_cpu_load_active=False,
            cpu_simulation_already_stopped=False,
        )
        with self.assertRaises(ValueError):
            critic_validate_proposal({
                "incident_context": invalid_context,
                "remediation_proposal": {
                    "action": CPU_LOAD_ACTION,
                    "execution_supported": True,
                    "requires_approval": True,
                },
            })


    # A cleared alert must not pass the atomic PostgreSQL execution claim.
    def test_postgres_restart_rechecks_alert_status_before_claim(self):
        import json
        import uuid
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        # Insert one approved incident into the isolated test database.
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at,
                    updated_at, report, investigation_status, incident_status,
                    alert_status, remediation_status, remediation_action
                ) VALUES (?, ?, ?, 'Completed', ?, ?, ?, 'Completed', 'Open',
                          'Firing', 'Approved', ?)
            """, (
                f"pytest-{uuid.uuid4().hex}", "PostgreSQLDown", "/api/orders",
                api.get_current_timestamp(), api.get_current_timestamp(),
                "Review Status: Completed\nDecision: Accept",
                json.dumps({"action": "restart_postgres_container",
                            "execution_supported": True, "requires_approval": True}),
            )).lastrowid

        # Clear the alert after preflight checks, immediately before execution is claimed.
        def clear_alert():
            with api.get_db_connection() as db:
                db.execute("UPDATE incidents SET alert_status='Cleared' WHERE incident_id=?", (incident_id,))
            return False

        try:
            with patch.object(api, "check_postgres_availability", side_effect=clear_alert), \
                 patch.object(api.subprocess, "run") as docker_restart:
                with self.assertRaises(HTTPException) as raised:
                    api.restart_postgres_remediation({
                        "incident_id": incident_id,
                        "approved_action": "restart_postgres_container",
                    })
            self.assertEqual(raised.exception.status_code, 409)
            docker_restart.assert_not_called()
            with api.get_db_connection() as db:
                row = db.execute(
                    "SELECT alert_status, remediation_status FROM incidents WHERE incident_id=?",
                    (incident_id,),
                ).fetchone()
            self.assertEqual((row["alert_status"], row["remediation_status"]), ("Cleared", "Approved"))
        finally:
            # Remove the synthetic record; the real incident database is never used.
            with api.get_db_connection() as db:
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))



    # An interrupted PostgreSQL restart is reconciled from health without rerunning Docker.
    def test_postgres_interrupted_restart_reconciles_without_restarting(self):
        import json, uuid
        from datetime import datetime, timedelta, timezone
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        # Model a process that stopped more than one Docker timeout ago.
        stale_updated_at = (datetime.now(timezone.utc) - timedelta(seconds=61)).isoformat()
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at, updated_at,
                    report, investigation_status, incident_status, alert_status,
                    remediation_status, remediation_action
                ) VALUES (?, 'PostgreSQLDown', '/api/orders', 'Completed', ?, ?, ?,
                          'Completed', 'Open', 'Firing', 'Executing', ?)
            """, (
                f"pytest-{uuid.uuid4().hex}", api.get_current_timestamp(),
                stale_updated_at, "Review Status: Completed\nDecision: Accept",
                json.dumps({"action": "restart_postgres_container",
                            "execution_supported": True, "requires_approval": True}),
            )).lastrowid

        try:
            with patch.object(api, "check_postgres_availability", return_value=False), \
                 patch.object(api.subprocess, "run") as docker_restart:
                with self.assertRaises(HTTPException) as raised:
                    api.restart_postgres_remediation({
                        "incident_id": incident_id,
                        "approved_action": "restart_postgres_container",
                    })
            self.assertEqual(raised.exception.status_code, 409)
            docker_restart.assert_not_called()
            with api.get_db_connection() as db:
                status = db.execute(
                    "SELECT remediation_status FROM incidents WHERE incident_id=?",
                    (incident_id,),
                ).fetchone()["remediation_status"]
            self.assertEqual(status, "Execution Uncertain")

            with patch.object(api, "check_postgres_availability", return_value=True), \
                 patch.object(api.subprocess, "run") as docker_restart:
                result = api.restart_postgres_remediation({
                    "incident_id": incident_id,
                    "approved_action": "restart_postgres_container",
                })
            self.assertTrue(result["reconciled"])
            self.assertEqual(result["execution_status"], "Executed")
            docker_restart.assert_not_called()
            with api.get_db_connection() as db:
                status = db.execute(
                    "SELECT remediation_status FROM incidents WHERE incident_id=?",
                    (incident_id,),
                ).fetchone()["remediation_status"]
            self.assertEqual(status, "Executed")
        finally:
            with api.get_db_connection() as db:
                # Delete child timeline events before their parent incident (foreign-key order).
                db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))


    # A duplicate request must not treat a live Docker restart as an interrupted one.
    def test_postgres_duplicate_request_does_not_reconcile_active_restart(self):
        import json, threading, uuid, subprocess
        from concurrent.futures import ThreadPoolExecutor
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        # Insert an approved incident into the isolated test database.
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at, updated_at,
                    report, investigation_status, incident_status, alert_status,
                    remediation_status, remediation_action
                ) VALUES (?, 'PostgreSQLDown', '/api/orders', 'Completed', ?, ?, ?,
                          'Completed', 'Open', 'Firing', 'Approved', ?)
            """, (
                f"pytest-{uuid.uuid4().hex}", api.get_current_timestamp(),
                api.get_current_timestamp(), "Review Status: Completed\nDecision: Accept",
                json.dumps({"action": "restart_postgres_container",
                            "execution_supported": True, "requires_approval": True}),
            )).lastrowid

        # Pause Docker so the duplicate request arrives while execution is active.
        docker_started, finish_docker = threading.Event(), threading.Event()
        payload = {"incident_id": incident_id, "approved_action": "restart_postgres_container"}

        def fake_docker_restart(command, **kwargs):
            docker_started.set()
            if not finish_docker.wait(timeout=5):
                raise TimeoutError("Mocked Docker command was not released")
            return subprocess.CompletedProcess(command, 0, stdout="sre-postgres", stderr="")

        try:
            with patch.object(api, "check_postgres_availability", return_value=False) as health_check, \
                 patch.object(api.subprocess, "run", side_effect=fake_docker_restart) as docker_restart:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    first_request = executor.submit(api.restart_postgres_remediation, payload)
                    try:
                        self.assertTrue(docker_started.wait(timeout=5))
                        with self.assertRaises(HTTPException) as raised:
                            api.restart_postgres_remediation(payload)
                        self.assertEqual(raised.exception.status_code, 409)
                        self.assertIn("already in progress", raised.exception.detail.lower())
                    finally:
                        finish_docker.set()
                    self.assertEqual(first_request.result(timeout=10)["execution_status"], "Executed")
                health_check.assert_called_once()
                docker_restart.assert_called_once()

            # Confirm one execution claim and a final Executed state.
            with api.get_db_connection() as db:
                status = db.execute(
                    "SELECT remediation_status FROM incidents WHERE incident_id=?",
                    (incident_id,),
                ).fetchone()["remediation_status"]
                starts = db.execute("""
                    SELECT COUNT(*) FROM incident_events
                    WHERE incident_id=? AND event_type='Remediation Started'
                """, (incident_id,)).fetchone()[0]
            self.assertEqual((status, starts), ("Executed", 1))
        finally:
            # Remove child events before the synthetic incident.
            finish_docker.set()
            with api.get_db_connection() as db:
                db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))


    # A real Docker timeout must become uncertain and never trigger a blind retry.
    def test_postgres_timeout_stays_uncertain_until_health_reconciliation(self):
        import json, uuid, subprocess
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        # Create an isolated approved PostgreSQL incident.
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at, updated_at,
                    report, investigation_status, incident_status, alert_status,
                    remediation_status, remediation_action
                ) VALUES (?, 'PostgreSQLDown', '/api/orders', 'Completed', ?, ?, ?,
                          'Completed', 'Open', 'Firing', 'Approved', ?)
            """, (
                f"pytest-{uuid.uuid4().hex}", api.get_current_timestamp(),
                api.get_current_timestamp(), "Review Status: Completed\nDecision: Accept",
                json.dumps({"action": "restart_postgres_container",
                            "execution_supported": True, "requires_approval": True}),
            )).lastrowid

        payload = {"incident_id": incident_id, "approved_action": "restart_postgres_container"}
        timeout = subprocess.TimeoutExpired(["docker", "restart", "sre-postgres"], 45)
        try:
            with patch.object(api, "check_postgres_availability", side_effect=[False, False, True]) as health, \
                 patch.object(api.subprocess, "run", side_effect=timeout) as docker_restart:
                # The actual command timeout must be persisted as an uncertain outcome.
                with self.assertRaises(HTTPException) as raised:
                    api.restart_postgres_remediation(payload)
                self.assertEqual(raised.exception.status_code, 504)
                with api.get_db_connection() as db:
                    status = db.execute(
                        "SELECT remediation_status FROM incidents WHERE incident_id=?",
                        (incident_id,),
                    ).fetchone()["remediation_status"]
                self.assertEqual(status, "Execution Uncertain")

                # While PostgreSQL is still down, recovery must not rerun Docker.
                with self.assertRaises(HTTPException) as raised:
                    api.restart_postgres_remediation(payload)
                self.assertEqual(raised.exception.status_code, 409)

                # Once PostgreSQL is healthy, reconcile the prior attempt without rerunning it.
                result = api.restart_postgres_remediation(payload)

            self.assertTrue(result["reconciled"])
            self.assertEqual(result["execution_status"], "Executed")
            self.assertEqual(health.call_count, 3)
            docker_restart.assert_called_once()
        finally:
            # Delete timeline events before the synthetic incident to satisfy the foreign key.
            with api.get_db_connection() as db:
                db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))


    # A definite Docker command failure must remain retryable, not falsely executed.
    def test_postgres_docker_command_failure_returns_to_approved(self):
        import json, uuid, subprocess
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        # Create an isolated, approved PostgreSQL incident.
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at, updated_at,
                    report, investigation_status, incident_status, alert_status,
                    remediation_status, remediation_action
                ) VALUES (?, 'PostgreSQLDown', '/api/orders', 'Completed', ?, ?, ?,
                          'Completed', 'Open', 'Firing', 'Approved', ?)
            """, (
                f"pytest-{uuid.uuid4().hex}", api.get_current_timestamp(),
                api.get_current_timestamp(), "Review Status: Completed\nDecision: Accept",
                json.dumps({"action": "restart_postgres_container",
                            "execution_supported": True, "requires_approval": True}),
            )).lastrowid

        command = ["docker", "restart", "sre-postgres"]
        payload = {"incident_id": incident_id, "approved_action": "restart_postgres_container"}
        docker_error = subprocess.CalledProcessError(
            1, command, stderr="Docker daemon unavailable"
        )
        try:
            # Simulate a definite non-zero Docker result, not an ambiguous timeout.
            with patch.object(api, "check_postgres_availability", return_value=False), \
                 patch.object(api.subprocess, "run", side_effect=docker_error) as docker_restart:
                with self.assertRaises(HTTPException) as raised:
                    api.restart_postgres_remediation(payload)

            self.assertEqual(raised.exception.status_code, 500)
            docker_restart.assert_called_once()

            # The failed command must not be recorded as successfully executed.
            with api.get_db_connection() as db:
                incident = db.execute("""
                    SELECT remediation_status, remediation_resume_error
                    FROM incidents WHERE incident_id=?
                """, (incident_id,)).fetchone()
                event_types = [row[0] for row in db.execute(
                    "SELECT event_type FROM incident_events WHERE incident_id=?",
                    (incident_id,),
                ).fetchall()]

            self.assertEqual(incident["remediation_status"], "Approved")
            self.assertIn("Docker daemon unavailable", incident["remediation_resume_error"])
            self.assertIn("Remediation Failed", event_types)
            self.assertNotIn("Remediation Executed", event_types)
        finally:
            # Remove timeline rows before the synthetic incident to respect the foreign key.
            with api.get_db_connection() as db:
                db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))


    # Manual closure requires an approved manual-only proposal and a cleared live alert.
    def test_manual_recovery_resolution_requires_confirmation_and_cleared_alert(self):
        import json, uuid
        from fastapi import HTTPException
        from unittest.mock import patch
        import app as api

        fingerprint = f"pytest-{uuid.uuid4().hex}"
        starts_at = "2026-12-12T07:20:20.457Z"
        with api.get_db_connection() as db:
            incident_id = db.execute("""
                INSERT INTO incidents (
                    fingerprint, alert_name, endpoint, status, started_at, updated_at,
                    alert_payload, report, investigation_status, incident_status,
                    alert_status, remediation_status, verification_status, remediation_action
                ) VALUES (?, 'APIHighLatency', '/health', 'Completed', ?, ?, ?, ?,
                          'Completed', 'Open', 'Cleared', 'Manual Guidance', 'Not Verified', ?)
            """, (
                fingerprint, api.get_current_timestamp(), api.get_current_timestamp(),
                json.dumps({"fingerprint": fingerprint, "startsAt": starts_at}),
                "Review Status: Completed\nDecision: Accept",
                json.dumps({
                    "action": "manual_diagnostic_review", "execution_supported": False,
                    "requires_approval": True,
                    "critic_review": {"decision": "accept_with_limitations"},
                }),
            )).lastrowid

        try:
            with patch.object(api, "fetch_active_alertmanager_alerts", return_value=[]):
                with self.assertRaises(HTTPException) as raised:
                    api.resolve_manual_incident_endpoint(incident_id, {"confirmed": False})
                self.assertEqual(raised.exception.status_code, 400)

            payload = {
                "confirmed": True,
                "verification_note": "Checked /health returns HTTP 200 and confirmed normal response latency.",
            }
            active_episode = [{"fingerprint": fingerprint, "startsAt": starts_at}]
            with patch.object(api, "fetch_active_alertmanager_alerts", return_value=active_episode):
                with self.assertRaises(HTTPException) as raised:
                    api.resolve_manual_incident_endpoint(incident_id, payload)
                self.assertEqual(raised.exception.status_code, 409)

            with patch.object(api, "fetch_active_alertmanager_alerts", return_value=[]):
                result = api.resolve_manual_incident_endpoint(incident_id, payload)
            self.assertEqual(result["incident_status"], "Resolved")
            self.assertEqual(result["remediation_status"], "Manual Guidance")
            self.assertEqual(result["verification_status"], "Verified")
            with api.get_db_connection() as db:
                row = db.execute(
                    "SELECT incident_status, remediation_status, verification_status FROM incidents WHERE incident_id=?",
                    (incident_id,),
                ).fetchone()
                events = [item[0] for item in db.execute(
                    "SELECT event_type FROM incident_events WHERE incident_id=?", (incident_id,)
                ).fetchall()]
            self.assertEqual(tuple(row), ("Resolved", "Manual Guidance", "Verified"))
            self.assertIn("Manual Recovery Verified", events)
            self.assertIn("Incident Resolved", events)
        finally:
            # Remove timeline entries before the synthetic incident.
            with api.get_db_connection() as db:
                db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
                db.execute("DELETE FROM incidents WHERE incident_id=?", (incident_id,))

    # Keep the CPU demonstration bounded but long enough for approval and verification.
    def test_cpu_simulation_duration_is_bounded_at_ten_minutes(self):
        import app as api

        self.assertEqual(api.CPU_LOAD_MAX_DURATION_SECONDS, 600)

if __name__ == "__main__":
    unittest.main(verbosity=2)

