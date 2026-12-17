# Import modules for monitoring, logging, database storage, and timestamps.
import time
import logging
from logging.handlers import RotatingFileHandler
import sqlite3
import json
import hashlib
import threading
import uuid
import os
import hmac
import requests

# Import utilities for database paths and timestamps.
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone
from contextlib import asynccontextmanager, contextmanager

# Load local secrets without overriding values already supplied by the process.
PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".env.postgres", override=False)
load_dotenv(PROJECT_DIR / ".env", override=False)

# Require separate tokens for dashboard/API access and Alertmanager webhooks.
SRE_API_TOKEN = os.getenv("SRE_API_TOKEN", "").strip()
ALERTMANAGER_WEBHOOK_TOKEN = os.getenv("ALERTMANAGER_WEBHOOK_TOKEN", "").strip()

# Import FastAPI request and body handling components.
from fastapi import FastAPI, Request, BackgroundTasks, HTTPException, Body
from fastapi.responses import JSONResponse

# Import Prometheus monitoring components.
from prometheus_client import Counter, Histogram, Gauge, make_asgi_app

# Import the compiled LangGraph workflows.
from investigation_graph import investigation_graph
from remediation_graph import (
    start_remediation,
    resume_remediation,
    is_test_error_alert_status_eligible,
)

# PostgreSQL container restart is dispatched through a restricted internal proxy.


# Manage application startup and shutdown through FastAPI's lifespan API.
@asynccontextmanager
async def application_lifespan(_application):
    try:
        # Stop any CPU demonstration left active by an earlier in-process lifespan.
        cpu_stop_result = stop_simulated_cpu_load()
        if not cpu_stop_result["stopped"]:
            logger.warning(
                "CPU-load workers did not stop completely during application startup: %s",
                cpu_stop_result,
            )

        # Create the zero-valued counter for the simulated test endpoint.
        REQUEST_COUNT.labels("GET", "/test-error", "500").inc(0)

        # Start exactly one PostgreSQL health monitor for this application lifespan.
        start_postgres_health_monitor()

        yield
    finally:
        # Stop and join the monitor before the application lifespan exits.
        stop_postgres_health_monitor()

        # Stop controlled CPU workers when the application shuts down.
        cpu_stop_result = stop_simulated_cpu_load()
        if not cpu_stop_result["stopped"]:
            logger.warning(
                "CPU-load workers are still stopping during application shutdown: %s",
                cpu_stop_result,
            )


# Create the FastAPI application with the managed lifespan.
app = FastAPI(
    title="Autonomous SRE - Demo Service",
    lifespan=application_lifespan,
)

# Read monitoring and restricted Docker-proxy endpoints from the runtime environment.
ALERTMANAGER_URL = os.getenv("ALERTMANAGER_URL", "http://127.0.0.1:9093").rstrip("/")
PROMETHEUS_BASE_URL = os.getenv("PROMETHEUS_BASE_URL", "http://127.0.0.1:9090").rstrip("/")
DOCKER_RESTART_PROXY_URL = os.getenv("DOCKER_RESTART_PROXY_URL", "").rstrip("/")
DOCKER_RESTART_PROXY_TOKEN = os.getenv("DOCKER_RESTART_PROXY_TOKEN", "").strip()


# Import the PostgreSQL driver.
import psycopg

# Create a connection to the PostgreSQL application database.
def get_postgres_connection():
    # Read the database password from the ignored .env.postgres file or process environment.
    postgres_password = os.getenv("POSTGRES_PASSWORD", "").strip()
    if not postgres_password:
        raise RuntimeError(
            "POSTGRES_PASSWORD is missing. Set it in the local .env.postgres file."
        )

    # Use Docker service DNS inside containers and preserve local defaults outside Docker.
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5433")),
        dbname=os.getenv("SRE_POSTGRES_DB", "sre_application_db"),
        user=os.getenv("SRE_POSTGRES_USER", "sre_app"),
        password=postgres_password,
        connect_timeout=3
    )

# Create an API endpoint to retrieve orders from PostgreSQL.
@app.get("/api/orders")
def get_orders():
    # Connect to the PostgreSQL application database.
    connection = get_postgres_connection()

    try:
        # Create a cursor to execute SQL queries.
        cursor = connection.cursor()

        # Retrieve all orders from the database.
        cursor.execute("SELECT * FROM orders;")

        # Fetch the order records.
        orders = cursor.fetchall()

        # Return the records as the API response.
        return {"orders": orders}

    finally:
        # Close the PostgreSQL connection after the request.
        connection.close()


# Use the persistent project database unless an environment path is supplied.
DATABASE_PATH = Path(
    os.getenv("SRE_DATABASE_PATH")
    or (Path(__file__).resolve().parent / "incidents.db")
)


# Generate a UTC timestamp.
def get_current_timestamp():
    return datetime.now(timezone.utc).isoformat()


# Create a reusable SQLite database connection.
@contextmanager
def get_db_connection():
    # Open the database with a timeout for concurrent operations.
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)

    # Enforce declared foreign-key relationships for this connection.
    connection.execute("PRAGMA foreign_keys = ON")

    # Return rows using column names.
    connection.row_factory = sqlite3.Row

    try:
        # Provide the connection to the calling function.
        yield connection

        # Commit successful database changes.
        connection.commit()

    except Exception:
        # Roll back unsuccessful database changes.
        connection.rollback()
        raise

    finally:
        # Always close the connection.
        connection.close()


# Create the database and safely migrate existing records.
def initialize_database():
    with get_db_connection() as connection:

        # Create the incidents table for new installations.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL,
                alert_name TEXT,
                severity TEXT,
                endpoint TEXT,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT,
                alert_payload TEXT,
                report TEXT,
                error TEXT
            )
        """)

        # Read the existing database columns.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add the investigation status column when missing.
        if "investigation_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN investigation_status TEXT NOT NULL DEFAULT 'Pending'
            """)

            # Preserve the investigation state from the old status column.
            connection.execute("""
                UPDATE incidents
                SET investigation_status = CASE
                    WHEN status = 'Completed' THEN 'Completed'
                    WHEN status = 'Failed' THEN 'Failed'
                    WHEN status = 'Investigating' THEN 'Investigating'
                    WHEN status = 'Resolved' AND report IS NOT NULL
                        THEN 'Completed'
                    WHEN status = 'Resolved' AND error IS NOT NULL
                        THEN 'Failed'
                    WHEN status = 'Resolved' THEN 'Pending'
                    ELSE status
                END
            """)

        # Add the incident lifecycle column when missing.
        if "incident_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN incident_status TEXT NOT NULL DEFAULT 'Open'
            """)

            # Preserve the old lifecycle values temporarily.
            connection.execute("""
                UPDATE incidents
                SET incident_status = CASE
                    WHEN status = 'Resolved' OR resolved_at IS NOT NULL
                        THEN 'Resolved'
                    ELSE 'Open'
                END
            """)

        # Refresh the column list after the first migrations.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add the monitoring alert state.
        if "alert_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN alert_status TEXT NOT NULL DEFAULT 'Firing'
            """)

            # Reclassify old resolved records as alert-cleared records.
            connection.execute("""
                UPDATE incidents
                SET alert_status = CASE
                    WHEN incident_status = 'Resolved'
                         OR resolved_at IS NOT NULL
                        THEN 'Cleared'
                    ELSE 'Firing'
                END
            """)

        # Refresh the column list.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add the timestamp when the monitoring alert cleared.
        if "alert_cleared_at" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN alert_cleared_at TEXT
            """)

            # Preserve old resolution timestamps as alert-clear timestamps.
            connection.execute("""
                UPDATE incidents
                SET alert_cleared_at = resolved_at
                WHERE alert_status = 'Cleared'
                  AND resolved_at IS NOT NULL
            """)

        # Refresh the column list.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add remediation status.
        if "remediation_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_status TEXT NOT NULL
                DEFAULT 'Not Performed'
            """)

        # Refresh the column list.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add recovery verification status.
        if "verification_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN verification_status TEXT NOT NULL
                DEFAULT 'Not Verified'
            """)

        # Refresh the column list.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add a field for the proposed remediation action.
        if "remediation_action" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_action TEXT
            """)

        # Refresh the column list.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Add a field for remediation execution results.
        if "remediation_result" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_result TEXT
            """)

        # Refresh the existing incident table columns.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        # Track the status of LangGraph workflow resumption.
        if "remediation_resume_status" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_resume_status TEXT
                NOT NULL DEFAULT 'Not Started'
            """)

        # Store the reason when workflow resumption fails.
        if "remediation_resume_error" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_resume_error TEXT
            """)

        # Track the latest workflow resumption attempt.
        if "remediation_resume_updated_at" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_resume_updated_at TEXT
            """)

        # Store a unique LangGraph checkpoint thread for each remediation attempt.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }
        if "remediation_thread_id" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN remediation_thread_id TEXT
            """)

        # Track when a cleared incident was recovered by a verified related incident.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }
        if "recovery_source_incident_id" not in existing_columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN recovery_source_incident_id INTEGER
            """)

        # Convert previously completed manual approvals into a terminal state.
        manual_rows = connection.execute("""
            SELECT incident_id, remediation_action
            FROM incidents
            WHERE remediation_status = 'Approved'
              AND remediation_resume_status = 'Completed'
        """).fetchall()
        for manual_row in manual_rows:
            try:
                saved_proposal = json.loads(
                    manual_row["remediation_action"] or "{}"
                )
            except (json.JSONDecodeError, TypeError):
                saved_proposal = {}
            if (
                saved_proposal.get("action") == "manual_diagnostic_review"
                and saved_proposal.get("execution_supported") is False
            ):
                connection.execute("""
                    UPDATE incidents
                    SET remediation_status = 'Manual Guidance',
                        updated_at = ?
                    WHERE incident_id = ?
                """, (get_current_timestamp(), manual_row["incident_id"]))

        # Correct historical false resolutions.
        connection.execute("""
            UPDATE incidents
            SET incident_status = 'Open',
                resolved_at = NULL
            WHERE incident_status = 'Resolved'
              AND verification_status != 'Verified'
        """)

        # Keep the legacy status column compatible with older dashboard code.
        connection.execute("""
            UPDATE incidents
            SET status = investigation_status
            WHERE investigation_status IS NOT NULL
        """)

        # Create an index for fingerprint searches.
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_fingerprint
            ON incidents (fingerprint)
        """)

        # Create an index for lifecycle status filtering.
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_status
            ON incidents (incident_status)
        """)

        # Store every incident lifecycle event separately.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                actor TEXT NOT NULL,
                metadata TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents (incident_id)
            )
        """)

        # Speed up chronological event retrieval for each incident.
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_events
            ON incident_events (incident_id, timestamp)
        """)

        # Persist small application-wide state values across server restarts.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS system_state (
                state_key TEXT PRIMARY KEY,
                state_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        # Start with the demo fault enabled only on a brand-new database.
        connection.execute("""
            INSERT OR IGNORE INTO system_state (
                state_key,
                state_value,
                updated_at
            )
            VALUES ('simulated_test_fault_active', 'true', ?)
        """, (get_current_timestamp(),))

        # Add an independent, disabled-by-default switch for API latency simulation.
        connection.execute("""
            INSERT OR IGNORE INTO system_state (
                state_key,
                state_value,
                updated_at
            )
            VALUES ('simulated_api_latency_active', 'false', ?)
        """, (get_current_timestamp(),))

        # Add an independent, disabled-by-default switch for CPU-load simulation.
        connection.execute("""
            INSERT OR IGNORE INTO system_state (
                state_key,
                state_value,
                updated_at
            )
            VALUES ('simulated_cpu_load_active', 'false', ?)
        """, (get_current_timestamp(),))


# Initialize the database and apply migrations.
initialize_database()


# Read the persisted simulated fault state.
def is_simulated_test_fault_active():
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT state_value FROM system_state WHERE state_key = ?",
            ("simulated_test_fault_active",)
        ).fetchone()

    # Fail safely if the state row is unexpectedly missing.
    return bool(row and row["state_value"].lower() == "true")


# Persist a change to the simulated fault state.
def set_simulated_test_fault_active(active: bool):
    with get_db_connection() as connection:
        connection.execute("""
            INSERT INTO system_state (
                state_key,
                state_value,
                updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(state_key) DO UPDATE SET
                state_value = excluded.state_value,
                updated_at = excluded.updated_at
        """, (
            "simulated_test_fault_active",
            "true" if active else "false",
            get_current_timestamp()
        ))


# Read the independent simulated API-latency state.
def is_simulated_api_latency_active():
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT state_value FROM system_state WHERE state_key = ?",
            ("simulated_api_latency_active",)
        ).fetchone()

    # Treat a missing or malformed state as disabled.
    return bool(row and str(row["state_value"]).lower() == "true")


# Persist the simulated API-latency state independently of the HTTP 500 fault.
def set_simulated_api_latency_active(active: bool):
    with get_db_connection() as connection:
        connection.execute("""
            INSERT INTO system_state (
                state_key,
                state_value,
                updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(state_key) DO UPDATE SET
                state_value = excluded.state_value,
                updated_at = excluded.updated_at
        """, (
            "simulated_api_latency_active",
            "true" if active else "false",
            get_current_timestamp()
        ))


# Keep the CPU demonstration bounded and independently stoppable.
CPU_LOAD_MAX_DURATION_SECONDS = 600
CPU_LOAD_DUTY_CYCLE = 0.90
CPU_LOAD_STOP_EVENT = threading.Event()
CPU_LOAD_LOCK = threading.RLock()
CPU_LOAD_MANAGER_THREAD = None
CPU_LOAD_WORKER_THREADS = []


# Read the persisted simulated CPU-load state.
def is_simulated_cpu_load_active():
    with get_db_connection() as connection:
        row = connection.execute(
            "SELECT state_value FROM system_state WHERE state_key = ?",
            ("simulated_cpu_load_active",)
        ).fetchone()

    # Treat missing or malformed state as disabled.
    return bool(row and str(row["state_value"]).lower() == "true")


# Persist whether the controlled CPU demonstration is active.
def set_simulated_cpu_load_active(active: bool):
    with get_db_connection() as connection:
        connection.execute("""
            INSERT INTO system_state (
                state_key, state_value, updated_at
            )
            VALUES (?, ?, ?)
            ON CONFLICT(state_key) DO UPDATE SET
                state_value = excluded.state_value,
                updated_at = excluded.updated_at
        """, (
            "simulated_cpu_load_active",
            "true" if active else "false",
            get_current_timestamp()
        ))


# Run one cooperative CPU worker without creating child operating-system processes.
def _cpu_load_worker(stop_event: threading.Event, deadline: float):
    # Use a sizeable payload so hashlib performs its work in native code.
    payload = (b"autonomous-sre-controlled-cpu-demo-" * 2048)

    # Alternate bounded work periods with short pauses to avoid a constant unthrottled spin.
    while not stop_event.is_set() and time.monotonic() < deadline:
        cycle_started = time.monotonic()
        busy_until = cycle_started + CPU_LOAD_DUTY_CYCLE

        # Perform CPU work only during the configured duty-cycle window.
        while not stop_event.is_set() and time.monotonic() < busy_until:
            hashlib.sha256(payload).digest()

        # Yield the remaining portion of a one-second cycle.
        remaining = 1.0 - (time.monotonic() - cycle_started)
        if remaining > 0:
            stop_event.wait(remaining)


# Coordinate a bounded set of CPU workers and always clear the persisted state at exit.
def _run_cpu_load_simulation(duration_seconds: int, worker_count: int):
    global CPU_LOAD_MANAGER_THREAD, CPU_LOAD_WORKER_THREADS

    deadline = time.monotonic() + duration_seconds
    workers = [
        threading.Thread(
            target=_cpu_load_worker,
            args=(CPU_LOAD_STOP_EVENT, deadline),
            name=f"sre-cpu-load-{index + 1}",
            daemon=True,
        )
        for index in range(worker_count)
    ]

    try:
        # Publish worker handles so the emergency-stop path can observe shutdown.
        with CPU_LOAD_LOCK:
            CPU_LOAD_WORKER_THREADS = workers

        # Start each bounded worker.
        for worker in workers:
            worker.start()

        # Wait for the fixed deadline or an explicit stop request.
        for worker in workers:
            worker.join()
    finally:
        # Signal every worker to stop if startup or coordination fails unexpectedly.
        CPU_LOAD_STOP_EVENT.set()
        for worker in workers:
            # Each worker checks the stop event after a bounded hash operation.
            worker.join()

        # Clear the persisted state even if the worker controller exits unexpectedly.
        try:
            set_simulated_cpu_load_active(False)
        finally:
            with CPU_LOAD_LOCK:
                CPU_LOAD_WORKER_THREADS = []
                if CPU_LOAD_MANAGER_THREAD is threading.current_thread():
                    CPU_LOAD_MANAGER_THREAD = None
            logger.info("Controlled CPU-load simulation stopped")


# Start the bounded CPU demonstration with one worker per logical processor.
def start_simulated_cpu_load():
    global CPU_LOAD_MANAGER_THREAD

    with CPU_LOAD_LOCK:
        # Avoid overlapping CPU-load simulations.
        if CPU_LOAD_MANAGER_THREAD and CPU_LOAD_MANAGER_THREAD.is_alive():
            raise RuntimeError("A simulated CPU-load run is already active")

        # Clear any stop request left by a previous run.
        CPU_LOAD_STOP_EVENT.clear()

        # Use all logical processors so the host-level average can cross the alert threshold.
        worker_count = max(1, int(os.cpu_count() or 1))
        duration_seconds = CPU_LOAD_MAX_DURATION_SECONDS
        set_simulated_cpu_load_active(True)

        # Run CPU workers in a daemon coordinator thread, not inside the API request.
        CPU_LOAD_MANAGER_THREAD = threading.Thread(
            target=_run_cpu_load_simulation,
            args=(duration_seconds, worker_count),
            name="sre-cpu-load-controller",
            daemon=True,
        )
        try:
            CPU_LOAD_MANAGER_THREAD.start()
        except Exception:
            # Roll back the active state if the controller thread cannot start.
            CPU_LOAD_MANAGER_THREAD = None
            set_simulated_cpu_load_active(False)
            raise

    return {
        "status": "enabled",
        "simulated_cpu_load_active": True,
        "worker_count": worker_count,
        "duty_cycle_percent": int(CPU_LOAD_DUTY_CYCLE * 100),
        "maximum_duration_seconds": duration_seconds,
    }


# Stop the CPU demonstration promptly and confirm that the workers have exited.
def stop_simulated_cpu_load():
    CPU_LOAD_STOP_EVENT.set()

    with CPU_LOAD_LOCK:
        manager_thread = CPU_LOAD_MANAGER_THREAD
        worker_threads = list(CPU_LOAD_WORKER_THREADS)

    # Give the manager and workers a bounded interval to stop.
    if manager_thread and manager_thread is not threading.current_thread():
        manager_thread.join(timeout=12)
    for worker in worker_threads:
        worker.join(timeout=1)

    # Confirm both the coordinator and every owned worker have exited.
    manager_remaining = bool(manager_thread and manager_thread.is_alive())
    workers_remaining = sum(worker.is_alive() for worker in worker_threads)
    stopped = not manager_remaining and workers_remaining == 0

    # Do not clear the persisted state while a CPU worker is still running.
    if stopped:
        set_simulated_cpu_load_active(False)

    return {
        "stopped": stopped,
        "simulated_cpu_load_active": is_simulated_cpu_load_active(),
        "workers_remaining": workers_remaining,
        "manager_running": manager_remaining,
    }


# Insert an incident event using an existing database transaction.
def _insert_incident_event(
    connection,
    incident_id: int,
    event_type: str,
    description: str,
    actor: str,
    metadata: dict = None
):
    # Prepare the event timestamp and metadata.
    event_timestamp = get_current_timestamp()
    event_metadata = json.dumps(metadata or {})

    # Insert the event without committing the caller's transaction.
    connection.execute("""
        INSERT INTO incident_events (
            incident_id,
            event_type,
            description,
            actor,
            metadata,
            timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        incident_id,
        event_type,
        description,
        actor,
        event_metadata,
        event_timestamp
    ))

    # Return the saved event timestamp.
    return event_timestamp


# Record an event in its own database transaction.
def record_incident_event(
    incident_id: int,
    event_type: str,
    description: str,
    actor: str,
    metadata: dict = None
):
    with get_db_connection() as connection:
        return _insert_incident_event(
            connection,
            incident_id,
            event_type,
            description,
            actor,
            metadata
        )


# Configure application logging.
logger = logging.getLogger("sre_app")

# Set the logging level.
logger.setLevel(logging.INFO)

# Prevent duplicate log messages.
logger.propagate = False

# Configure handlers only once.
if not logger.handlers:

    # Define a common logging format.
    log_format = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
    )

    # Display logs in the terminal.
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(log_format)

    # Rotate application logs to prevent unbounded disk usage.
    log_file_path = Path(
        os.getenv("SRE_LOG_FILE")
        or (Path(__file__).resolve().parent / "app.log")
    )
    file_handler = RotatingFileHandler(
        log_file_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8"
    )
    file_handler.setFormatter(log_format)

    # Attach both handlers.
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)


# Record non-critical timeline events without changing workflow outcomes.
def record_incident_event_safely(
    incident_id: int,
    event_type: str,
    description: str,
    actor: str,
    metadata: dict = None
):
    try:
        return record_incident_event(
            incident_id,
            event_type,
            description,
            actor,
            metadata
        )
    except Exception:
        # Keep event-storage problems visible without failing the main workflow.
        logger.exception(
            "Could not record event '%s' for incident %s",
            event_type,
            incident_id
        )
        return None


# Count incoming HTTP requests.
REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total number of HTTP requests",
    ["method", "endpoint", "status"],
)

# Export PostgreSQL connectivity as a Prometheus gauge (1 = up, 0 = down).
POSTGRES_HEALTH = Gauge(
    "postgres_up",
    "PostgreSQL database connectivity status",
)

# Keep the health metric refreshed independently of user traffic.
POSTGRES_MONITOR_STOP = threading.Event()
POSTGRES_MONITOR_LOCK = threading.Lock()
POSTGRES_MONITOR_THREAD = None

# Perform a lightweight PostgreSQL connectivity check and update the gauge.
def refresh_postgres_health():
    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
        cursor.close()
        connection.close()
        POSTGRES_HEALTH.set(1)
    except Exception as error:
        POSTGRES_HEALTH.set(0)
        logger.warning("PostgreSQL health probe failed: %s", error)

# Poll PostgreSQL every five seconds so Prometheus sees fresh health values.
def postgres_health_monitor():
    while not POSTGRES_MONITOR_STOP.is_set():
        refresh_postgres_health()
        POSTGRES_MONITOR_STOP.wait(5)

# Start one tracked PostgreSQL monitor thread and avoid duplicate monitors.
def start_postgres_health_monitor():
    global POSTGRES_MONITOR_THREAD

    with POSTGRES_MONITOR_LOCK:
        if POSTGRES_MONITOR_THREAD and POSTGRES_MONITOR_THREAD.is_alive():
            return POSTGRES_MONITOR_THREAD

        POSTGRES_MONITOR_STOP.clear()
        monitor_thread = threading.Thread(
            target=postgres_health_monitor,
            name="postgres-health-monitor",
            daemon=True,
        )
        POSTGRES_MONITOR_THREAD = monitor_thread

        try:
            monitor_thread.start()
        except Exception:
            POSTGRES_MONITOR_THREAD = None
            POSTGRES_MONITOR_STOP.set()
            raise

        return monitor_thread

# Signal the PostgreSQL monitor and wait for its thread to exit.
def stop_postgres_health_monitor():
    global POSTGRES_MONITOR_THREAD

    POSTGRES_MONITOR_STOP.set()

    with POSTGRES_MONITOR_LOCK:
        monitor_thread = POSTGRES_MONITOR_THREAD

    if monitor_thread and monitor_thread is not threading.current_thread():
        monitor_thread.join(timeout=6)

    stopped = not monitor_thread or not monitor_thread.is_alive()

    with POSTGRES_MONITOR_LOCK:
        if stopped and POSTGRES_MONITOR_THREAD is monitor_thread:
            POSTGRES_MONITOR_THREAD = None

    if not stopped:
        logger.warning("PostgreSQL health monitor did not stop within the shutdown timeout")

    return stopped


# Require bearer tokens for operator routes and Alertmanager webhooks.
@app.middleware("http")
async def require_api_token(request: Request, call_next):
    # Keep health and Prometheus metrics reachable by local monitoring components.
    request_path = request.url.path
    if request_path in {"/", "/health"} or request_path == "/metrics" or request_path.startswith("/metrics/"):
        return await call_next(request)

    # Use a separate credential for the Alertmanager webhook.
    if request_path == "/alerts":
        expected_token = f"Bearer {ALERTMANAGER_WEBHOOK_TOKEN}"
        if not ALERTMANAGER_WEBHOOK_TOKEN:
            return JSONResponse(
                status_code=503,
                content={"detail": "ALERTMANAGER_WEBHOOK_TOKEN is not configured."},
            )
    else:
        # Fail closed when the operator token has not been configured.
        if not SRE_API_TOKEN:
            return JSONResponse(
                status_code=503,
                content={"detail": "SRE_API_TOKEN is not configured on the API service."},
            )
        expected_token = f"Bearer {SRE_API_TOKEN}"

    # Compare the complete bearer header without leaking token contents.
    supplied_token = request.headers.get("Authorization", "")
    if not hmac.compare_digest(supplied_token, expected_token):
        return JSONResponse(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            content={"detail": "A valid bearer token is required."},
        )

    return await call_next(request)


# Measure HTTP request duration.
REQUEST_DURATION = Histogram(
    "http_request_duration_seconds",
    "Time taken to process HTTP requests",
    ["endpoint"],
)



# Monitor every incoming HTTP request.
@app.middleware("http")
async def record_request(request: Request, call_next):

    # Record the request start time.
    start_time = time.perf_counter()

    # Use 500 as the default status if processing fails.
    status = 500

    try:
        # Process the incoming request.
        response = await call_next(request)

        # Capture the actual response status.
        status = response.status_code

        # Return the response.
        return response

    finally:
        # Calculate request duration.
        duration = time.perf_counter() - start_time

        # Get the requested endpoint.
        endpoint = request.url.path

        # Increment the Prometheus request counter.
        REQUEST_COUNT.labels(
            request.method,
            endpoint,
            str(status)
        ).inc()

        # Record request duration.
        REQUEST_DURATION.labels(endpoint).observe(duration)

        # Log request information.
        logger.info(
            "method=%s endpoint=%s status=%s duration=%.4fs",
            request.method,
            endpoint,
            status,
            duration,
        )


# Define the home endpoint.
@app.get("/")
def home():

    # Return the service status.
    return {
        "message": "SRE monitored application is running"
    }


# Define a health endpoint that reports PostgreSQL connectivity.
@app.get("/health")
def health():
    try:
        # Run an immediate check instead of relying only on the background probe.
        connection = get_postgres_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
        cursor.close()
        connection.close()
        POSTGRES_HEALTH.set(1)
        return {"status": "ok", "postgres": "connected"}
    except Exception as error:
        # Publish the failure immediately for monitoring and recovery verification.
        POSTGRES_HEALTH.set(0)
        logger.warning("Health endpoint detected PostgreSQL failure: %s", error)
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "postgres": "unavailable"},
        )


# Expose Prometheus metrics.
metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)


# Generate a controlled HTTP 500 error when the simulated fault is active.
@app.get("/test-error")
def test_error():

    # Check the persisted fault state rather than a process-local variable.
    if is_simulated_test_fault_active():

        # Log the intentional test failure.
        logger.warning(
            "method=GET endpoint=/test-error status=500 "
            "reason=intentional_test_error"
        )

        # Return an actual HTTP 500 response.
        return JSONResponse(
            status_code=500,
            content={
                "message": "This is an intentional test error"
            }
        )

    # Return success when the simulated fault is disabled.
    return {
        "message": "Simulated test fault is disabled",
        "status": "healthy"
    }


# Generate a controlled slow response for API-latency monitoring tests.
@app.get("/test-latency")
def test_latency():
    # Read the separately persisted latency switch.
    latency_active = is_simulated_api_latency_active()

    # Apply artificial delay only while an explicitly enabled test is active.
    applied_delay_seconds = 1.5 if latency_active else 0.0
    if applied_delay_seconds:
        time.sleep(applied_delay_seconds)

    # Return the state so the approved action and verifier can confirm recovery.
    logger.info(
        "method=GET endpoint=/test-latency simulated_latency_active=%s artificial_delay_seconds=%.2f",
        latency_active,
        applied_delay_seconds,
    )
    return {
        "status": "healthy",
        "simulated_latency_active": latency_active,
        "applied_delay_seconds": applied_delay_seconds,
    }


@app.get("/test-exception")
async def test_exception():
    # Raise a genuine unhandled exception for monitoring validation.
    raise RuntimeError("Simulated unexpected application exception")

# Generate a stable fingerprint for an alert.
def get_alert_fingerprint(alert):

    # Prefer the fingerprint provided by Alertmanager.
    fingerprint = alert.get("fingerprint")

    if fingerprint:
        return fingerprint

    # Get alert labels and normalize malformed payload values.
    labels = alert.get("labels")
    if not isinstance(labels, dict):
        labels = {}

    # Convert labels into consistent JSON.
    labels_json = json.dumps(labels, sort_keys=True)

    # Generate a SHA-256 fingerprint.
    return hashlib.sha256(
        labels_json.encode()
    ).hexdigest()



# Create a new incident or reuse an incident with an active firing alert.
def get_or_create_incident(alert):

    # Identify the alert using its Alertmanager fingerprint.
    fingerprint = get_alert_fingerprint(alert)

    # Extract alert information from the alert labels.
    labels = alert.get("labels")
    if not isinstance(labels, dict):
        labels = {}

    alert_name = labels.get("alertname", "Unknown")
    severity = labels.get("severity", "Unknown")
    endpoint = labels.get("endpoint")
    # PostgreSQLDown impacts the PostgreSQL-backed orders endpoint.
    if alert_name == "PostgreSQLDown" and not endpoint:
        endpoint = "/api/orders"
    # HighCPUUsage is a host alert; retain its Windows Exporter instance identity.
    if str(alert_name).casefold() == "highcpuusage" and not endpoint:
        endpoint = labels.get("instance") or "windows-host"

    # Generate the current timestamp.
    current_time = get_current_timestamp()

    with get_db_connection() as connection:

        # Lock the database for a safe incident creation check.
        connection.execute("BEGIN IMMEDIATE")


        # Retrieve active incidents for this alert fingerprint.
        existing_rows = connection.execute("""
            SELECT incident_id, alert_payload
            FROM incidents
            WHERE fingerprint = ?
              AND alert_status = 'Firing'
              AND incident_status != 'Resolved'
            ORDER BY incident_id DESC
        """, (fingerprint,)).fetchall()

        # Read the current Alertmanager firing episode timestamp.
        incoming_start = alert.get("startsAt")
        existing = None

        # Match only the same firing episode.
        for row in existing_rows:
            try:
                saved_alert = json.loads(
                    row["alert_payload"] or "{}"
                )
            except (json.JSONDecodeError, TypeError):
                saved_alert = {}

            # When startsAt exists, require an exact episode match.
            if incoming_start:
                if saved_alert.get("startsAt") == incoming_start:
                    existing = row
                    break

            # Preserve duplicate protection for older alerts without startsAt.
            else:
                existing = row
                break

        # Reuse the incident only for a duplicate notification
        # belonging to the same firing episode.
        if existing:
            incident_id = existing["incident_id"]
            return incident_id, False


        # Create a new incident for a new firing episode.
        cursor = connection.execute("""
            INSERT INTO incidents (
                fingerprint,
                alert_name,
                severity,
                endpoint,
                status,
                started_at,
                updated_at,
                alert_payload,
                investigation_status,
                incident_status,
                alert_status,
                remediation_status,
                verification_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            fingerprint,
            alert_name,
            severity,
            endpoint,
            "Investigating",
            current_time,
            current_time,
            json.dumps(alert),
            "Investigating",
            "Open",
            "Firing",
            "Not Performed",
            "Not Verified",
        ))

        # Capture the newly created incident ID.
        incident_id = cursor.lastrowid

        # Record the incident creation event.
        _insert_incident_event(
            connection,
            incident_id,
            "Incident Created",
            f"New incident created for alert: {alert_name}",
            "Alertmanager",
            metadata={
                "alert_name": alert_name,
                "severity": severity,
                "endpoint": endpoint,
                "fingerprint": fingerprint
            }
        )

    # Return the new incident ID and schedule its investigation.
    return incident_id, True



# Update investigation progress without changing incident lifecycle.
def update_incident(
    incident_id,
    status,
    report=None,
    error=None
):

    # Generate the update timestamp.
    current_time = get_current_timestamp()

    with get_db_connection() as connection:

        # Update investigation fields only.
        connection.execute("""
            UPDATE incidents
            SET investigation_status = ?,
                status = ?,
                updated_at = ?,
                report = COALESCE(?, report),
                error = ?
            WHERE incident_id = ?
        """, (
            status,
            status,
            current_time,
            report,
            error,
            incident_id,
        ))


# Normalize an Alertmanager episode timestamp before comparing API representations.
def normalize_alert_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


# Read the active alert episodes from Alertmanager's authoritative API.
def fetch_active_alertmanager_alerts():
    try:
        response = requests.get(
            f"{ALERTMANAGER_URL}/api/v2/alerts",
            params={
                "active": "true",
                "silenced": "true",
                "inhibited": "true",
                "unprocessed": "true",
            },
            timeout=1.5,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, list):
            raise ValueError("Alertmanager returned an invalid alert list")
        return payload
    except (requests.RequestException, ValueError, TypeError) as error:
        logger.warning("Could not read Alertmanager active alerts: %s", error)

    # Prometheus is a safe read-only fallback when Alertmanager's API is unavailable.
    try:
        response = requests.get(
            f"{PROMETHEUS_BASE_URL}/api/v1/alerts",
            timeout=1.5,
        )
        response.raise_for_status()
        payload = response.json()
        alerts = payload.get("data", {}).get("alerts", [])
        if payload.get("status") != "success" or not isinstance(alerts, list):
            raise ValueError("Prometheus returned an invalid active-alert response")
        return [
            {
                "fingerprint": None,
                "labels": item.get("labels", {}),
                "startsAt": item.get("activeAt"),
                "status": {"state": item.get("state", "")},
            }
            for item in alerts
            if isinstance(item, dict) and item.get("state") == "firing"
        ]
    except (requests.RequestException, ValueError, TypeError, AttributeError) as fallback_error:
        logger.warning("Could not read Prometheus active alerts fallback: %s", fallback_error)
        return None


# Match one stored incident to the same Alertmanager fingerprint and firing episode.
def is_alert_episode_active(fingerprint, saved_alert, active_alerts):
    saved_start = normalize_alert_timestamp(
        (saved_alert or {}).get("startsAt")
    )
    for active_alert in active_alerts:
        if not isinstance(active_alert, dict):
            continue
        active_fingerprint = active_alert.get("fingerprint")
        if active_fingerprint:
            if str(active_fingerprint) != str(fingerprint):
                continue
        else:
            # Prometheus does not expose Alertmanager fingerprints; compare stored labels.
            saved_labels = (saved_alert or {}).get("labels", {})
            active_labels = active_alert.get("labels", {})
            if not isinstance(saved_labels, dict) or not isinstance(active_labels, dict):
                continue
            if not saved_labels or any(active_labels.get(key) != value for key, value in saved_labels.items()):
                continue
        active_start_value = active_alert.get("startsAt")
        active_start = normalize_alert_timestamp(active_start_value)
        # When both timestamps exist, never confuse a later episode with an older one.
        if saved_start is not None and active_start is not None:
            if abs((saved_start - active_start).total_seconds()) <= 2:
                return True
            continue
        # If an older record lacks startsAt, fingerprint is the safest available key.
        if saved_start is None or active_start is None:
            return True
    return False


# Find a verified recovery for a cleared episode of the same PostgreSQL service.
def find_related_postgres_recovery_source(candidate, incidents):
    # Only correlate the one PostgreSQL-backed service covered by this demo.
    if str(candidate["alert_name"] or "").casefold() != "postgresqldown":
        return None
    if str(candidate["endpoint"] or "") != "/api/orders":
        return None

    # Require the candidate alert to have started before it was cleared.
    candidate_started = normalize_alert_timestamp(candidate["started_at"])
    candidate_cleared = normalize_alert_timestamp(candidate["alert_cleared_at"])
    if candidate_started is None or candidate_cleared is None:
        return None
    if candidate_cleared < candidate_started:
        return None

    # Read resource labels so a different configured target is never correlated.
    try:
        candidate_payload = json.loads(candidate["alert_payload"] or "{}")
    except (json.JSONDecodeError, TypeError):
        candidate_payload = {}
    candidate_labels = candidate_payload.get("labels", {})
    if not isinstance(candidate_labels, dict):
        candidate_labels = {}

    resource_keys = (
        "instance", "job", "database", "cluster", "namespace",
        "service", "container", "pod"
    )

    for source in incidents:
        # A recovery must come from a different incident.
        if int(source["incident_id"]) == int(candidate["incident_id"]):
            continue
        if str(source["alert_name"] or "").casefold() != "postgresqldown":
            continue
        if str(source["endpoint"] or "") != "/api/orders":
            continue

        # The source must have executed and verified the approved recovery.
        if (
            source["incident_status"] != "Resolved"
            or source["remediation_status"] != "Executed"
            or source["verification_status"] != "Verified"
        ):
            continue

        source_resolved = normalize_alert_timestamp(source["resolved_at"])
        if source_resolved is None:
            continue

        # Only borrow recovery evidence when it falls inside this alert episode:
        # the outage episode had started, then the related recovery completed,
        # and finally this candidate's alert cleared.
        if not (candidate_started <= source_resolved <= candidate_cleared):
            continue

        # Fingerprints can differ when Alertmanager labels evolve. Compare every
        # resource label shared by both episodes and reject any target mismatch.
        try:
            source_payload = json.loads(source["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            source_payload = {}
        source_labels = source_payload.get("labels", {})
        if not isinstance(source_labels, dict):
            source_labels = {}

        resource_mismatch = any(
            key in candidate_labels
            and key in source_labels
            and str(candidate_labels[key]) != str(source_labels[key])
            for key in resource_keys
        )
        if resource_mismatch:
            continue

        # This project has one configured PostgreSQL target (sre-postgres).
        # Matching PostgreSQLDown + /api/orders + the time interval is the
        # authoritative service identity when no shared resource labels exist.
        return source

    return None


# Reconcile stored alert and incident states with the active Alertmanager episodes.
def reconcile_incident_lifecycle_states():
    # Measure the authoritative alert lookup separately from SQLite reconciliation.
    lifecycle_started = time.perf_counter()
    alert_fetch_started = time.perf_counter()
    active_alerts = fetch_active_alertmanager_alerts()
    alert_fetch_seconds = time.perf_counter() - alert_fetch_started
    if active_alerts is None:
        logger.warning(
            "incident_timing stage=lifecycle_reconcile alertmanager_fetch=%.4fs "
            "sqlite_reconcile=not_run total=%.4fs result=unavailable",
            alert_fetch_seconds,
            time.perf_counter() - lifecycle_started,
        )
        return False

    current_time = get_current_timestamp()
    changed_count = 0
    db_reconcile_started = time.perf_counter()
    sqlite_lock_wait_seconds = 0.0
    incidents_scanned = 0

    with get_db_connection() as connection:
        # Measure time waiting to acquire SQLite's immediate write transaction.
        lock_started = time.perf_counter()
        connection.execute("BEGIN IMMEDIATE")
        sqlite_lock_wait_seconds = time.perf_counter() - lock_started
        rows = connection.execute("""
            SELECT incident_id, fingerprint, alert_name, endpoint, started_at,
                   resolved_at, alert_payload, alert_status, alert_cleared_at,
                   incident_status, remediation_status, verification_status,
                   recovery_source_incident_id
            FROM incidents
            ORDER BY incident_id
        """).fetchall()
        incidents_scanned = len(rows)

        # Evaluate each stored alert episode against Alertmanager's active list.
        for row in rows:
            try:
                saved_alert = json.loads(row["alert_payload"] or "{}")
            except (json.JSONDecodeError, TypeError):
                saved_alert = {}

            active = is_alert_episode_active(
                row["fingerprint"], saved_alert, active_alerts
            )
            incident_id = row["incident_id"]
            effective_alert_status = row["alert_status"]
            effective_clear_time = row["alert_cleared_at"]

            if active:
                # An active episode must never remain marked cleared or resolved.
                if (
                    row["incident_status"] == "Resolved"
                    or row["alert_status"] != "Firing"
                ):
                    connection.execute("""
                        UPDATE incidents
                        SET alert_status = 'Firing',
                            alert_cleared_at = NULL,
                            incident_status = 'Open',
                            resolved_at = NULL,
                            recovery_source_incident_id = NULL,
                            updated_at = ?
                        WHERE incident_id = ?
                    """, (current_time, incident_id))
                    _insert_incident_event(
                        connection,
                        incident_id,
                        "Alert State Reconciled",
                        "Alertmanager confirms this alert episode is still active; the incident remains open.",
                        "Lifecycle Reconciler",
                        metadata={
                            "fingerprint": row["fingerprint"],
                            "startsAt": saved_alert.get("startsAt"),
                        },
                    )
                    changed_count += 1
                continue

            # If this call discovers the clear, carry the new values forward in
            # memory so related-recovery reconciliation can happen immediately.
            if effective_alert_status == "Firing":
                effective_alert_status = "Cleared"
                effective_clear_time = effective_clear_time or current_time
                connection.execute("""
                    UPDATE incidents
                    SET alert_status = 'Cleared',
                        alert_cleared_at = COALESCE(alert_cleared_at, ?),
                        updated_at = ?
                    WHERE incident_id = ?
                """, (effective_clear_time, current_time, incident_id))
                _insert_incident_event(
                    connection,
                    incident_id,
                    "Alert Cleared",
                    "Alertmanager no longer reports this firing episode as active.",
                    "Lifecycle Reconciler",
                    metadata={
                        "fingerprint": row["fingerprint"],
                        "startsAt": saved_alert.get("startsAt"),
                    },
                )
                changed_count += 1

            if effective_alert_status != "Cleared":
                continue

            # First resolve an incident using its own successfully verified action.
            if (
                row["incident_status"] != "Resolved"
                and row["remediation_status"] == "Executed"
                and row["verification_status"] == "Verified"
            ):
                connection.execute("""
                    UPDATE incidents
                    SET incident_status = 'Resolved',
                        resolved_at = COALESCE(resolved_at, ?),
                        updated_at = ?
                    WHERE incident_id = ?
                      AND alert_status = 'Cleared'
                      AND remediation_status = 'Executed'
                      AND verification_status = 'Verified'
                """, (effective_clear_time, current_time, incident_id))
                _insert_incident_event(
                    connection,
                    incident_id,
                    "Incident Resolved",
                    "Incident resolved after its alert cleared and its own recovery verification succeeded.",
                    "Lifecycle Reconciler",
                )
                changed_count += 1
                continue

            # A later-cleared PostgreSQLDown episode can share recovery evidence
            # from another incident that restarted and verified this same service.
            if row["incident_status"] != "Resolved":
                candidate = dict(row)
                candidate["alert_status"] = effective_alert_status
                candidate["alert_cleared_at"] = effective_clear_time
                source = find_related_postgres_recovery_source(candidate, rows)
                if source is not None:
                    source_id = int(source["incident_id"])
                    resolved_time = effective_clear_time or current_time
                    connection.execute("""
                        UPDATE incidents
                        SET incident_status = 'Resolved',
                            verification_status = 'Verified',
                            recovery_source_incident_id = ?,
                            resolved_at = COALESCE(resolved_at, ?),
                            updated_at = ?
                        WHERE incident_id = ?
                          AND alert_status = 'Cleared'
                          AND incident_status != 'Resolved'
                    """, (
                        source_id,
                        resolved_time,
                        current_time,
                        incident_id,
                    ))
                    _insert_incident_event(
                        connection,
                        incident_id,
                        "Recovery Verified by Related Incident",
                        f"The same PostgreSQL service was recovered and verified by Incident #{source_id}; this alert episode is also cleared.",
                        "Lifecycle Reconciler",
                        metadata={
                            "recovery_source_incident_id": source_id,
                            "source_resolved_at": source["resolved_at"],
                            "candidate_started_at": row["started_at"],
                            "candidate_alert_cleared_at": effective_clear_time,
                        },
                    )
                    _insert_incident_event(
                        connection,
                        incident_id,
                        "Incident Resolved",
                        f"Incident resolved after related Incident #{source_id} verified recovery of the same PostgreSQL service.",
                        "Lifecycle Reconciler",
                        metadata={"recovery_source_incident_id": source_id},
                    )
                    changed_count += 1

    sqlite_reconcile_seconds = time.perf_counter() - db_reconcile_started
    lifecycle_total_seconds = time.perf_counter() - lifecycle_started
    logger.info(
        "incident_timing stage=lifecycle_reconcile alertmanager_fetch=%.4fs "
        "sqlite_reconcile=%.4fs sqlite_lock_wait=%.4fs total=%.4fs "
        "incidents_scanned=%s active_alerts=%s changed=%s",
        alert_fetch_seconds,
        sqlite_reconcile_seconds,
        sqlite_lock_wait_seconds,
        lifecycle_total_seconds,
        incidents_scanned,
        len(active_alerts),
        changed_count,
    )
    if changed_count:
        logger.info("Lifecycle reconciliation updated %s incident state(s)", changed_count)
    return True


# Record an Alertmanager clear and resolve only when recovery is already verified.
def clear_alert(alert):
    fingerprint = get_alert_fingerprint(alert)
    alert_start = alert.get("startsAt")
    current_time = get_current_timestamp()
    incident_id = None
    cleared_now = False
    resolved_now = False

    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute("""
            SELECT incident_id, alert_payload, alert_status, incident_status,
                   remediation_status, verification_status
            FROM incidents
            WHERE fingerprint = ?
            ORDER BY incident_id DESC
        """, (fingerprint,)).fetchall()

        matched = None
        if alert_start:
            for row in rows:
                try:
                    saved_alert = json.loads(row["alert_payload"] or "{}")
                except (json.JSONDecodeError, TypeError):
                    saved_alert = {}
                if normalize_alert_timestamp(saved_alert.get("startsAt")) == normalize_alert_timestamp(alert_start):
                    matched = row
                    break
        elif rows:
            matched = rows[0]

        if matched:
            incident_id = matched["incident_id"]
            cleared_now = matched["alert_status"] != "Cleared"
            connection.execute("""
                UPDATE incidents
                SET alert_status = 'Cleared',
                    alert_cleared_at = COALESCE(alert_cleared_at, ?),
                    updated_at = ?
                WHERE incident_id = ?
            """, (current_time, current_time, incident_id))

            if cleared_now:
                _insert_incident_event(
                    connection,
                    incident_id,
                    "Alert Cleared",
                    "Alertmanager confirmed that this firing episode has cleared.",
                    "Alertmanager",
                    metadata={"startsAt": alert_start},
                )

            # Alert clear alone does not resolve an incident; verified recovery is required.
            if (
                matched["incident_status"] != "Resolved"
                and matched["remediation_status"] == "Executed"
                and matched["verification_status"] == "Verified"
            ):
                connection.execute("""
                    UPDATE incidents
                    SET incident_status = 'Resolved',
                        resolved_at = COALESCE(resolved_at, ?),
                        updated_at = ?
                    WHERE incident_id = ?
                      AND alert_status = 'Cleared'
                      AND remediation_status = 'Executed'
                      AND verification_status = 'Verified'
                """, (current_time, current_time, incident_id))
                _insert_incident_event(
                    connection,
                    incident_id,
                    "Incident Resolved",
                    "Incident resolved after Alertmanager cleared the alert and recovery was verified.",
                    "Lifecycle Reconciler",
                )
                resolved_now = True

    if incident_id:
        logger.info(
            "Alert episode cleared for incident %s; resolved=%s",
            incident_id,
            resolved_now,
        )
    return incident_id


# Resolve only when remediation, recovery verification, and alert clearance agree.
def resolve_verified_incident(incident_id):
    current_time = get_current_timestamp()
    active_alerts = fetch_active_alertmanager_alerts()

    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        incident = connection.execute("""
            SELECT fingerprint, alert_payload, alert_status, remediation_status,
                   verification_status, incident_status
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if not incident:
            raise HTTPException(404, "Incident not found")
        if incident["remediation_status"] != "Executed":
            raise HTTPException(409, "Incident cannot be resolved before remediation is executed")
        if incident["verification_status"] != "Verified":
            raise HTTPException(409, "Incident cannot be resolved before recovery is verified")

        try:
            saved_alert = json.loads(incident["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            saved_alert = {}

        # If Alertmanager is reachable, use its same-episode state as the source of truth.
        episode_active = None
        if active_alerts is not None:
            episode_active = is_alert_episode_active(
                incident["fingerprint"], saved_alert, active_alerts
            )

        if episode_active is True:
            # Keep the incident open until the alert episode itself clears.
            connection.execute("""
                UPDATE incidents
                SET alert_status = 'Firing',
                    alert_cleared_at = NULL,
                    incident_status = 'Open',
                    resolved_at = NULL,
                    updated_at = ?
                WHERE incident_id = ?
            """, (current_time, incident_id))
            _insert_incident_event(
                connection,
                incident_id,
                "Recovery Verified - Awaiting Alert Clear",
                "Service recovery checks passed; the same Alertmanager episode is still active, so the incident remains open.",
                "Lifecycle Reconciler",
            )
            return {
                "incident_id": incident_id,
                "incident_status": "Open",
                "alert_status": "Firing",
                "message": "Recovery verified; waiting for Alertmanager to clear this alert episode.",
            }

        if episode_active is None and incident["alert_status"] != "Cleared":
            # Do not claim resolution when the monitoring source cannot be checked.
            return {
                "incident_id": incident_id,
                "incident_status": incident["incident_status"],
                "alert_status": incident["alert_status"],
                "message": "Recovery verified; Alertmanager is unavailable, so resolution is waiting for a confirmed alert-clear notification.",
            }

        # The exact alert episode is cleared (or was already cleared by webhook).
        if incident["alert_status"] != "Cleared":
            connection.execute("""
                UPDATE incidents
                SET alert_status = 'Cleared',
                    alert_cleared_at = COALESCE(alert_cleared_at, ?),
                    updated_at = ?
                WHERE incident_id = ?
            """, (current_time, current_time, incident_id))
            _insert_incident_event(
                connection,
                incident_id,
                "Alert Cleared",
                "Alertmanager no longer reports this alert episode as active.",
                "Lifecycle Reconciler",
                metadata={"startsAt": saved_alert.get("startsAt")},
            )

        if incident["incident_status"] != "Resolved":
            connection.execute("""
                UPDATE incidents
                SET incident_status = 'Resolved',
                    resolved_at = COALESCE(resolved_at, ?),
                    updated_at = ?
                WHERE incident_id = ?
                  AND alert_status = 'Cleared'
                  AND remediation_status = 'Executed'
                  AND verification_status = 'Verified'
            """, (current_time, current_time, incident_id))
            _insert_incident_event(
                connection,
                incident_id,
                "Recovery Verified",
                "Service recovery checks passed.",
                "Verification Agent",
            )
            _insert_incident_event(
                connection,
                incident_id,
                "Incident Resolved",
                "Incident resolved after successful remediation, recovery verification, and alert clearance.",
                "SRE System",
            )

    logger.info("Incident %s resolved after recovery and alert clearance", incident_id)
    return {
        "incident_id": incident_id,
        "incident_status": "Resolved",
        "alert_status": "Cleared",
        "message": "Incident resolved after successful verification and alert clearance.",
    }


# Run LangGraph investigation as a background task.
def run_investigation(alert, incident_id):
    try:
        # Record investigation start without blocking the actual workflow.
        record_incident_event_safely(
            incident_id,
            "Investigation Started",
            "AI investigation started.",
            "Investigation Agent"
        )

        logger.info(
            "Background investigation started for incident %s",
            incident_id
        )

        # Extract alert labels for searchable trace metadata.
        labels = alert.get("labels", {})

        # Execute the graph with incident-specific LangSmith metadata.
        result = investigation_graph.invoke(
            {"alert": alert},
            config={
                "run_name": f"investigation-incident-{incident_id}",
                "tags": ["autonomous-sre", "investigation"],
                "metadata": {
                    "incident_id": incident_id,
                    "service_name": labels.get("service", "unknown"),
                    "alert_name": labels.get("alertname", "Unknown"),
                    "severity": labels.get("severity", "Unknown"),
                    "endpoint": labels.get("endpoint", "unknown"),
                }
            }
        )

        # Read the explicit graph outcome; never infer success from a report.
        workflow_status = (
            result.get("workflow_status")
            if isinstance(result, dict)
            else None
        )

        # Extract the report even when the graph did not reach an accepted state.
        report = (
            result.get("analysis", str(result))
            if isinstance(result, dict)
            else str(result)
        )

        if workflow_status == "completed":

            # Completed means the Critic explicitly accepted the final report.
            update_incident(
                incident_id=incident_id,
                status="Completed",
                report=report,
                error=None
            )

            record_incident_event_safely(
                incident_id,
                "Investigation Completed",
                "Investigation completed and passed workflow review.",
                "Investigation Agent",
                metadata={"workflow_status": workflow_status}
            )

            logger.info(
                "Investigation completed and accepted for incident %s",
                incident_id
            )

        else:

            # A limited, revised, fallback-reviewed, or insufficient report is
            # not a completed investigation and must not expose proposal controls.
            critic_review = result.get("critic_review", {}) if isinstance(result, dict) else {}
            analyst_draft = result.get("root_cause_draft", {}) if isinstance(result, dict) else {}
            critic_reason = str(critic_review.get("reason") or "").strip()
            analyst_error = str(analyst_draft.get("error") or "").strip()
            failure_reason = (
                f"Investigation was not accepted ({workflow_status or 'missing workflow_status'})."
            )
            if critic_reason:
                failure_reason += f" Critic: {critic_reason}"
            if analyst_error:
                failure_reason += f" Analyst: {analyst_error}"

            update_incident(
                incident_id=incident_id,
                status="Failed",
                report=report,
                error=failure_reason
            )

            # Record the failure without changing its persisted workflow status.
            record_incident_event_safely(
                incident_id,
                "Investigation Failed",
                failure_reason,
                "Investigation Agent",
                metadata={"workflow_status": workflow_status}
            )

            logger.warning(
                "Investigation was not accepted for incident %s: %s",
                incident_id,
                workflow_status
            )

    except Exception as error:

        # Persist any unexpected investigation failure when the database is available.
        try:
            update_incident(
                incident_id=incident_id,
                status="Failed",
                error=str(error)
            )
        except Exception:
            logger.exception(
                "Could not persist investigation failure for incident %s",
                incident_id
            )

        # Timeline logging must not hide the original investigation failure.
        record_incident_event_safely(
            incident_id,
            "Investigation Failed",
            f"Investigation failed: {error}",
            "Investigation Agent"
        )

        logger.exception(
            "Background investigation failed for incident %s",
            incident_id
        )



# Retry a failed investigation or rerun a report rejected by the Critic.
@app.post("/incidents/{incident_id}/investigation/retry")
def retry_investigation_endpoint(
    incident_id: int,
    background_tasks: BackgroundTasks
):
    # Atomically claim the investigation retry.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")

        # Read the incident's current investigation and remediation state.
        incident = connection.execute("""
            SELECT investigation_status, incident_status, alert_status,
                   alert_payload, report, remediation_status,
                   remediation_action, remediation_resume_status, verification_status
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        # Reject missing incidents.
        if not incident:
            raise HTTPException(404, "Incident not found")

        # Only open incidents can be investigated again.
        if incident["incident_status"] != "Open":
            raise HTTPException(409, "Only open incidents can be investigated again")

        # Retry only a failed investigation that has not executed or approved
        # an automated action. Manual guidance is non-executable and can be reset.
        is_failed_retry = (
            incident["investigation_status"] == "Failed"
            and incident["remediation_status"] not in {
                "Approved", "Awaiting Approval", "Starting",
                "Executed", "Execution Uncertain"
            }
        )

        # Detect an investigation completed with a Critic revision decision.
        report_has_revision_decision = any(
            line.strip().casefold() == "decision: revise"
            for line in str(incident["report"] or "").splitlines()
        )

        # Permit a completed investigation to rerun only after its rejected
        # manual workflow has been fully completed and its alert is still firing.
        is_revision_retry = (
            incident["investigation_status"] == "Completed"
            and incident["alert_status"] == "Firing"
            and incident["remediation_status"] == "Rejected"
            and incident["remediation_resume_status"] == "Completed"
            and report_has_revision_decision
        )

        # Reject every other investigation state.
        if not is_failed_retry and not is_revision_retry:
            raise HTTPException(
                409,
                "Investigation is not eligible for retry or Critic revision rerun"
            )

        # Recover the original alert payload.
        try:
            saved_alert = json.loads(incident["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            saved_alert = {}

        # Require the original alert labels.
        if not isinstance(saved_alert, dict) or not saved_alert.get("labels"):
            raise HTTPException(
                409,
                "Saved alert payload is unavailable for investigation retry"
            )

        # Reset investigation state for a Critic-rejected report.
        if is_revision_retry:
            current_time = get_current_timestamp()

            cursor = connection.execute("""
                UPDATE incidents
                SET investigation_status = 'Investigating',
                    status = 'Investigating',
                    report = NULL,
                    error = NULL,
                    remediation_status = 'Not Performed',
                    remediation_action = NULL,
                    remediation_result = NULL,
                    remediation_resume_status = 'Not Started',
                    remediation_resume_error = NULL,
                    remediation_resume_updated_at = ?,
                    remediation_thread_id = NULL,
                    verification_status = 'Not Verified',
                    updated_at = ?
                WHERE incident_id = ?
                  AND investigation_status = 'Completed'
                  AND incident_status = 'Open'
                  AND alert_status = 'Firing'
                  AND remediation_status = 'Rejected'
                  AND remediation_resume_status = 'Completed'
            """, (
                current_time,
                current_time,
                incident_id,
            ))

        else:
            # Manual guidance never executed a system change. Preserve its old
            # proposal in the timeline, then clear the non-executable state so
            # a newly accepted investigation can offer a fresh proposal.
            if incident["remediation_status"] == "Manual Guidance":
                _insert_incident_event(
                    connection,
                    incident_id,
                    "Manual Guidance Superseded by Investigation Retry",
                    "The previous manual-only guidance was retained in this event; a fresh accepted investigation may produce a new proposal.",
                    "Human",
                    metadata={"previous_proposal": incident["remediation_action"]},
                )

            cursor = connection.execute("""
                UPDATE incidents
                SET investigation_status = 'Investigating',
                    status = 'Investigating',
                    report = NULL,
                    error = NULL,
                    remediation_status = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN 'Not Performed' ELSE remediation_status END,
                    remediation_action = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN NULL ELSE remediation_action END,
                    remediation_result = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN NULL ELSE remediation_result END,
                    remediation_resume_status = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN 'Not Started' ELSE remediation_resume_status END,
                    remediation_resume_error = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN NULL ELSE remediation_resume_error END,
                    remediation_thread_id = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN NULL ELSE remediation_thread_id END,
                    verification_status = CASE
                        WHEN remediation_status IN ('Manual Guidance', 'Rejected', 'Start Failed')
                        THEN 'Not Verified' ELSE verification_status END,
                    updated_at = ?
                WHERE incident_id = ?
                  AND investigation_status = 'Failed'
                  AND incident_status = 'Open'
            """, (
                get_current_timestamp(),
                incident_id,
            ))

        # Ensure only one request successfully claimed the investigation.
        if cursor.rowcount != 1:
            raise HTTPException(
                409,
                "Investigation retry was already claimed"
            )

    # Schedule the investigation without blocking the API response.
    background_tasks.add_task(
        run_investigation,
        saved_alert,
        incident_id
    )

    # Record the retry in the existing incident timeline.
    record_incident_event_safely(
        incident_id,
        (
            "Investigation Re-run Requested"
            if is_revision_retry
            else "Investigation Retry Requested"
        ),
        (
            "A completed investigation rejected by the Critic was "
            "scheduled for a fresh investigation run."
            if is_revision_retry
            else "A failed investigation was manually retried."
        ),
        "Human"
    )

    return {
        "incident_id": incident_id,
        "investigation_status": "Investigating",
        "message": (
            "Critic revision investigation rerun scheduled."
            if is_revision_retry
            else "Investigation retry scheduled"
        )
    }



# Receive alerts sent by Alertmanager.
@app.post("/alerts")
async def receive_alert(
    request: Request,
    background_tasks: BackgroundTasks
):

    # Read the Alertmanager payload.
    try:
        alert_data = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON alert payload")

    # Validate the basic Alertmanager payload structure.
    if not isinstance(alert_data, dict):
        raise HTTPException(400, "Alert payload must be a JSON object")

    alerts = alert_data.get("alerts", [])

    if not isinstance(alerts, list):
        raise HTTPException(400, "The alerts field must be a list")

    # Log the received alert.
    logger.info("ALERT RECEIVED FROM ALERTMANAGER")
    logger.info("Alert details: %s", alert_data)

    # Store processing results.
    processed_alerts = []

    # Process every alert in the payload.
    for alert in alerts:

        # Ignore malformed alert entries.
        if not isinstance(alert, dict):
            processed_alerts.append({
                "status": "ignored",
                "reason": "invalid_alert_entry"
            })
            continue

        # Read the individual alert status.
        alert_status = alert.get("status")

        # Handle firing alerts.
        if alert_status == "firing":

            # Find or create the incident.
            incident_id, should_investigate = get_or_create_incident(
                alert
            )

            # Skip duplicate notifications.
            if not should_investigate:

                logger.info(
                    "Skipping duplicate notification for incident %s",
                    incident_id,
                )

                processed_alerts.append({
                    "incident_id": incident_id,
                    "alert_status": "Firing",
                    "status": "already_active",
                })

                continue

            # Schedule the investigation without blocking the webhook.
            background_tasks.add_task(
                run_investigation,
                alert,
                incident_id,
            )

            # Log background task scheduling.
            logger.info(
                "Background investigation scheduled for incident %s",
                incident_id,
            )

            # Record the current states.
            processed_alerts.append({
                "incident_id": incident_id,
                "investigation_status": "Investigating",
                "alert_status": "Firing",
                "incident_status": "Open",
            })

        # Handle resolved monitoring alerts.
        elif alert_status == "resolved":

            # Clear the alert without resolving the incident.
            incident_id = clear_alert(alert)

            if incident_id:

                processed_alerts.append({
                    "incident_id": incident_id,
                    "alert_status": "Cleared",
                    "message": "Alert cleared; incident lifecycle is unchanged",
                })

            else:

                logger.info(
                    "No matching incident found for cleared alert"
                )

                processed_alerts.append({
                    "status": "no_matching_incident",
                })

        else:

            # Record unsupported alert states without changing incident data.
            processed_alerts.append({
                "status": "ignored",
                "alert_status": alert_status
            })

    # Acknowledge the webhook without waiting for investigation.
    return {
        "message": "Alert notification received successfully",
        "status": "accepted",
        "processed_alerts": processed_alerts,
    }


# Provide a controlled endpoint for verified incident resolution.
@app.post("/incidents/{incident_id}/resolve")
def resolve_incident_endpoint(incident_id: int):

    # Resolve only if remediation and recovery verification succeeded.
    return resolve_verified_incident(incident_id)


# Resolve a naturally recovered incident after an operator records verification.
@app.post("/incidents/{incident_id}/resolve-manual")
def resolve_manual_incident_endpoint(incident_id: int, payload: dict = Body(...)):
    if not isinstance(payload, dict):
        raise HTTPException(400, "A confirmation and verification note are required")
    note = str(payload.get("verification_note") or "").strip()
    if payload.get("confirmed") is not True or len(note) < 15:
        raise HTTPException(400, "Explicit confirmation and a verification note of at least 15 characters are required")

    # Fail closed if the live monitoring source cannot confirm the alert has cleared.
    active_alerts = fetch_active_alertmanager_alerts()
    if active_alerts is None:
        raise HTTPException(503, "Alertmanager is unavailable; manual resolution is blocked")

    now = get_current_timestamp()
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        incident = connection.execute("""
            SELECT fingerprint, alert_payload, investigation_status, incident_status,
                   alert_status, remediation_status, verification_status,
                   remediation_resume_status, remediation_action
            FROM incidents WHERE incident_id = ?
        """, (incident_id,)).fetchone()
        if not incident:
            raise HTTPException(404, "Incident not found")
        if (incident["incident_status"] != "Open"
                or incident["investigation_status"] != "Completed"
                or incident["alert_status"] != "Cleared"
                or incident["remediation_status"] != "Manual Guidance"):
            raise HTTPException(409, "Manual resolution requires a completed open incident, cleared alert, and approved manual guidance")
        try:
            proposal = json.loads(incident["remediation_action"] or "{}")
            saved_alert = json.loads(incident["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            raise HTTPException(409, "Stored incident evidence is invalid; manual resolution is blocked")
        # Require the exact non-executable manual-only proposal shape.
        if (
            not isinstance(saved_alert, dict)
            or not isinstance(proposal, dict)
            or proposal.get("action") != "manual_diagnostic_review"
            or proposal.get("execution_supported") is not False
            or proposal.get("requires_approval") is not True
        ):
            raise HTTPException(409, "This incident does not have a valid manual-only proposal")

        # New proposals must include an accepted Remediation Safety Critic review.
        # Older persisted manual proposals may lack this field; in that case,
        # require both the recorded human approval and completed manual-guidance
        # workflow events before allowing operator-confirmed resolution.
        review = proposal.get("critic_review")
        if isinstance(review, dict):
            if review.get("decision") not in {"accept", "accept_with_limitations"}:
                raise HTTPException(409, "The Remediation Safety Critic did not accept this manual-only proposal")
        elif review is None:
            # Support legacy manual proposals whose persisted proposal omitted
            # Critic metadata, but require the real approval and terminal workflow
            # events in their correct chronological order.
            approval_event = connection.execute("""
                SELECT timestamp
                FROM incident_events
                WHERE incident_id = ?
                  AND event_type = 'Approval Granted'
                  AND actor = 'Human'
                ORDER BY timestamp DESC
                LIMIT 1
            """, (incident_id,)).fetchone()
            workflow_resumed_event = connection.execute("""
                SELECT timestamp
                FROM incident_events
                WHERE incident_id = ?
                  AND event_type = 'Workflow Resumed'
                  AND actor = 'System'
                ORDER BY timestamp DESC
                LIMIT 1
            """, (incident_id,)).fetchone()
            if (
                incident["remediation_resume_status"] != "Completed"
                or approval_event is None
                or workflow_resumed_event is None
                or workflow_resumed_event["timestamp"] < approval_event["timestamp"]
            ):
                raise HTTPException(
                    409,
                    "Manual proposal is missing Critic metadata and the audit history does not prove a completed human-approved manual workflow",
                )
        else:
            raise HTTPException(409, "The stored Remediation Safety Critic review is invalid")
        if is_alert_episode_active(incident["fingerprint"], saved_alert, active_alerts):
            raise HTTPException(409, "The original alert episode is still active in Alertmanager")

        cursor = connection.execute("""
            UPDATE incidents SET incident_status = 'Resolved', verification_status = 'Verified',
                resolved_at = ?, updated_at = ?
            WHERE incident_id = ? AND incident_status = 'Open' AND investigation_status = 'Completed'
              AND alert_status = 'Cleared' AND remediation_status = 'Manual Guidance'
              AND verification_status != 'Verified'
        """, (now, now, incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Incident state changed; refresh before resolving")

        # Preserve the operator's verification note in the incident audit timeline.
        _insert_incident_event(
            connection, incident_id, "Manual Recovery Verified",
            "Operator confirmed recovery after reviewing service health; no automated remediation was executed.",
            "Human Operator", metadata={"verification_method": "operator_manual", "verification_note": note},
        )
        _insert_incident_event(
            connection, incident_id, "Incident Resolved",
            "Incident closed after operator-confirmed recovery and Alertmanager clearance.",
            "Human Operator",
        )

    return {
        "incident_id": incident_id, "incident_status": "Resolved", "alert_status": "Cleared",
        "remediation_status": "Manual Guidance", "verification_status": "Verified",
        "message": "Resolved after operator-confirmed recovery; no automated remediation was executed.",
    }


# Return PostgreSQL and incident state before remediation.
def report_has_accepted_decision(report):
    """Require a completed Critic review and an explicit accept decision."""
    lines = [line.strip().casefold() for line in str(report or "").splitlines()]
    review_completed = "review status: completed" in lines
    critic_accepted = "decision: accept" in lines
    return review_completed and critic_accepted


def report_has_revision_decision(report):
    """Detect a report that the Critic explicitly rejected for revision."""
    return any(
        line.strip().casefold() == "decision: revise"
        for line in str(report or "").splitlines()
    )


def reconcile_unaccepted_investigations():
    """Make old Critic-rejected reports retryable instead of showing Completed."""
    # Measure SQLite lock acquisition and the quality-guard scan independently.
    quality_started = time.perf_counter()
    changed = 0
    sqlite_lock_wait_seconds = 0.0
    rows_scanned = 0
    with get_db_connection() as connection:
        lock_started = time.perf_counter()
        connection.execute("BEGIN IMMEDIATE")
        sqlite_lock_wait_seconds = time.perf_counter() - lock_started
        rows = connection.execute("""
            SELECT incident_id, report, investigation_status, incident_status
            FROM incidents
            WHERE investigation_status = 'Completed'
              AND incident_status = 'Open'
        """).fetchall()
        rows_scanned = len(rows)

        for row in rows:
            # A completed investigation must carry a completed Critic accept.
            # Only downgrade explicitly rejected or fallback-reviewed reports.
            report_text = str(row["report"] or "")
            has_fallback_review = any(
                line.strip().casefold() == "review status: fallback"
                for line in report_text.splitlines()
            )
            if not (report_has_revision_decision(report_text) or has_fallback_review):
                continue

            connection.execute("""
                UPDATE incidents
                SET investigation_status = 'Failed',
                    status = 'Failed',
                    error = COALESCE(
                        error,
                        'The final investigation report was not accepted by the Critic. Retry the investigation before proposing remediation.'
                    ),
                    updated_at = ?
                WHERE incident_id = ?
                  AND investigation_status = 'Completed'
                  AND incident_status = 'Open'
            """, (get_current_timestamp(), row["incident_id"]))
            _insert_incident_event(
                connection,
                row["incident_id"],
                "Investigation Marked Failed",
                "A previously stored report did not pass the Critic acceptance requirement and is now available for investigation retry.",
                "Investigation Quality Guard",
            )
            changed += 1

    # Log the quality-guard cost without changing its reconciliation behaviour.
    logger.info(
        "incident_timing stage=investigation_quality_reconcile total=%.4fs "
        "sqlite_lock_wait=%.4fs rows_scanned=%s changed=%s",
        time.perf_counter() - quality_started,
        sqlite_lock_wait_seconds,
        rows_scanned,
        changed,
    )
    return changed


def check_postgres_availability():
    """Return live PostgreSQL connectivity and refresh the Prometheus gauge."""
    connection = None
    available = False
    try:
        connection = get_postgres_connection()
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        available = True
    except Exception as error:
        logger.warning("PostgreSQL health check failed: %s", error)
        available = False
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                logger.exception("Could not close PostgreSQL health-check connection")

    POSTGRES_HEALTH.set(1 if available else 0)
    return available


@app.get("/internal/remediation/context/{incident_id}")
def get_remediation_context(incident_id: int):

    # Reconcile the exact alert episode before evaluating remediation eligibility.
    reconcile_incident_lifecycle_states()

    # Read the alert identity and incident state from the persistent database.
    with get_db_connection() as connection:
        incident = connection.execute("""
            SELECT alert_name, alert_payload, endpoint, investigation_status,
                   incident_status, alert_status, remediation_status, report
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

    # Reject requests for incidents that do not exist.
    if not incident:
        raise HTTPException(404, "Incident not found")

    # Older incident rows may have an empty alert_name; recover it from payload.
    alert_name = incident["alert_name"] or ""
    if not alert_name:
        try:
            saved_alert = json.loads(incident["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            saved_alert = {}
        labels = saved_alert.get("labels", {}) if isinstance(saved_alert, dict) else {}
        if isinstance(labels, dict):
            alert_name = labels.get("alertname", "") or ""

    # Classify the incident from both alert identity and the affected endpoint.
    # PostgreSQL remediation remains restricted to /api/orders and live DB failure.
    is_postgres_alert = alert_name.casefold() == "postgresqldown"
    is_orders_http500 = (
        alert_name.casefold() == "applicationhttp500"
        and incident["endpoint"] == "/api/orders"
    )
    is_test_error = (
        alert_name.casefold() == "applicationhttp500"
        and incident["endpoint"] == "/test-error"
    )
    is_api_latency_alert = alert_name.casefold() == "apihighlatency"
    is_simulated_api_latency_alert = (
        is_api_latency_alert and incident["endpoint"] == "/test-latency"
    )
    is_high_cpu_alert = alert_name.casefold() == "highcpuusage"
    postgres_recovery_candidate = is_postgres_alert or is_orders_http500

    # Check PostgreSQL only for incidents whose proposed recovery could affect it.
    postgres_available = (
        check_postgres_availability() if postgres_recovery_candidate else None
    )
    report_exists = bool(str(incident["report"] or "").strip())
    report_was_accepted = report_has_accepted_decision(incident["report"])
    alert_is_firing = str(incident["alert_status"] or "").casefold() == "firing"

    # Preserve the previously validated PostgreSQL restart eligibility conditions.
    eligible = (
        postgres_recovery_candidate
        and incident["endpoint"] == "/api/orders"
        and incident["investigation_status"] == "Completed"
        and incident["incident_status"] == "Open"
        and incident["remediation_status"] == "Starting"
        and alert_is_firing
        and not postgres_available
        and report_exists
        and report_was_accepted
    )

    # Prometheus can clear the HTTP 500 alert after its five-minute increase window expires.
    # Permit cleanup only for the same active simulated fault and accepted open incident.
    test_fault_alert_status_ok = is_test_error_alert_status_eligible(
        incident["alert_status"]
    )
    test_fault_active = is_simulated_test_fault_active() if is_test_error else False
    eligible_for_test_error = (
        is_test_error
        and incident["investigation_status"] == "Completed"
        and incident["incident_status"] == "Open"
        and incident["remediation_status"] == "Starting"
        and test_fault_alert_status_ok
        and test_fault_active
        and report_exists
        and report_was_accepted
    )

    # Keep API-latency recovery restricted to the dedicated simulated endpoint.
    latency_fault_active = (
        is_simulated_api_latency_active() if is_simulated_api_latency_alert else False
    )
    latency_alert_status_ok = str(incident["alert_status"] or "").casefold() in {
        "firing", "cleared"
    }
    eligible_for_api_latency = (
        is_simulated_api_latency_alert
        and incident["investigation_status"] == "Completed"
        and incident["incident_status"] == "Open"
        and incident["remediation_status"] == "Starting"
        and latency_alert_status_ok
        and latency_fault_active
        and report_exists
        and report_was_accepted
    )

    # Permit CPU remediation for an active owned simulation, or an already-stopped
    # simulation whose exact HighCPUUsage alert episode has cleared.
    cpu_load_active = is_simulated_cpu_load_active() if is_high_cpu_alert else False
    cpu_alert_status = str(incident["alert_status"] or "").casefold()
    cpu_alert_status_ok = cpu_alert_status in {"firing", "cleared"}
    cpu_simulation_already_stopped = (
        is_high_cpu_alert
        and not cpu_load_active
        and cpu_alert_status == "cleared"
    )
    eligible_for_cpu_remediation = (
        is_high_cpu_alert
        and incident["investigation_status"] == "Completed"
        and incident["incident_status"] == "Open"
        and incident["remediation_status"] == "Starting"
        and cpu_alert_status_ok
        and (cpu_load_active or cpu_simulation_already_stopped)
        and report_exists
        and report_was_accepted
    )

    # Explain exactly which kind of failure was observed.
    if eligible and is_postgres_alert:
        incident_type = "postgres_outage"
    elif eligible and is_orders_http500:
        incident_type = "application_http500_with_postgres_unavailable"
    elif eligible_for_test_error:
        incident_type = "application_http500_test_fault"
    elif eligible_for_api_latency:
        incident_type = "api_latency_simulation"
    elif eligible_for_cpu_remediation and cpu_load_active:
        incident_type = "high_cpu_simulation"
    elif eligible_for_cpu_remediation and cpu_simulation_already_stopped:
        incident_type = "high_cpu_simulation_already_stopped"
    elif is_high_cpu_alert:
        incident_type = "high_cpu_not_eligible"
    elif is_api_latency_alert:
        incident_type = "api_latency_not_eligible"
    elif postgres_recovery_candidate and not postgres_available:
        incident_type = "database_unavailable_not_eligible"
    elif is_postgres_alert:
        incident_type = "postgres_alert_database_healthy"
    elif is_test_error:
        incident_type = "application_http500_test_fault_not_eligible"
    else:
        incident_type = "application_http_error"

    return {
        "incident_id": incident_id,
        "alert_name": alert_name,
        "is_postgres_alert": is_postgres_alert,
        "is_orders_http500": is_orders_http500,
        "is_test_error": is_test_error,
        "test_fault_active": test_fault_active,
        "test_fault_alert_status_ok": test_fault_alert_status_ok,
        "eligible_for_test_error_remediation": eligible_for_test_error,
        "is_api_latency_alert": is_api_latency_alert,
        "is_simulated_api_latency_alert": is_simulated_api_latency_alert,
        "simulated_api_latency_active": latency_fault_active,
        "eligible_for_api_latency_remediation": eligible_for_api_latency,
        "is_high_cpu_alert": is_high_cpu_alert,
        "simulated_cpu_load_active": cpu_load_active,
        "cpu_simulation_already_stopped": cpu_simulation_already_stopped,
        "eligible_for_cpu_remediation": eligible_for_cpu_remediation,
        "postgres_recovery_candidate": postgres_recovery_candidate,
        "alert_status": incident["alert_status"],
        "endpoint": incident["endpoint"],
        "postgres_available": postgres_available,
        "investigation_status": incident["investigation_status"],
        "incident_status": incident["incident_status"],
        "eligible_for_remediation": eligible,
        "advisory_proposal_required": not (
            eligible
            or eligible_for_test_error
            or eligible_for_api_latency
            or eligible_for_cpu_remediation
        ),
        "incident_type": incident_type,
    }


# Start remediation for a completed investigation.
@app.post("/incidents/{incident_id}/remediation/start")
def start_remediation_endpoint(incident_id: int):

    # Create a fresh checkpoint identifier so old approvals cannot leak into a new run.
    checkpoint_id = uuid.uuid4().hex

    # Claim the right to start this workflow before calling LangGraph.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        incident = connection.execute("""
            SELECT alert_name, endpoint, alert_status, investigation_status,
                   incident_status, remediation_status, report
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if not incident:
            raise HTTPException(404, "Incident not found")
        if incident["investigation_status"] != "Completed":
            raise HTTPException(409, "Investigation is not completed successfully")
        if not report_has_accepted_decision(incident["report"]):
            raise HTTPException(409, "Investigation report has not passed completed Critic acceptance")
        if incident["incident_status"] != "Open":
            raise HTTPException(409, "Incident is not open")

        # Accept both the canonical and legacy pre-start values.
        allowed_start_statuses = {"Not Started", "Not Performed", "Start Failed"}
        if incident["remediation_status"] not in allowed_start_statuses:
            raise HTTPException(409, "Remediation has already been started or processed")

        current_time = get_current_timestamp()
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Starting',
                remediation_action = NULL,
                remediation_result = NULL,
                remediation_resume_status = 'Not Started',
                remediation_resume_error = NULL,
                remediation_resume_updated_at = ?,
                remediation_thread_id = ?,
                updated_at = ?
            WHERE incident_id = ?
              AND investigation_status = 'Completed'
              AND incident_status = 'Open'
              AND remediation_status IN ('Not Started', 'Not Performed', 'Start Failed')
        """, (current_time, checkpoint_id, current_time, incident_id))

        if cursor.rowcount != 1:
            raise HTTPException(409, "Another request already claimed remediation start")

        investigation_report = incident["report"] or ""

    try:
        # Start an isolated, checkpointed LangGraph run.
        result = start_remediation(
            incident_id,
            investigation_report,
            checkpoint_id=checkpoint_id,
        )
        proposal = result.get("remediation_proposal")

        if not isinstance(proposal, dict) or not proposal.get("action"):
            raise RuntimeError("Remediation graph returned an invalid proposal")
        if proposal.get("requires_approval") is not True:
            raise RuntimeError("Remediation proposal did not require human approval")
        critic_review = proposal.get("critic_review")
        if not isinstance(critic_review, dict) or critic_review.get("decision") not in {
            "accept", "accept_with_limitations"
        }:
            raise RuntimeError("Remediation proposal did not pass the Remediation Safety Critic")
        supported_actions = {
            "restart_postgres_container",
            "disable_simulated_test_fault",
            "disable_simulated_api_latency_fault",
            "stop_simulated_cpu_load",
        }
        if proposal.get("execution_supported") is True and proposal.get("action") not in supported_actions:
            raise RuntimeError("Remediation graph proposed an unsupported executable action")
        if proposal.get("action") == "disable_simulated_test_fault" and not (
            str(incident["alert_name"] or "").casefold() == "applicationhttp500"
            and incident["endpoint"] == "/test-error"
        ):
            raise RuntimeError("The simulated-fault action is restricted to ApplicationHTTP500 on /test-error")
        if proposal.get("action") == "disable_simulated_api_latency_fault" and not (
            str(incident["alert_name"] or "").casefold() == "apihighlatency"
            and incident["endpoint"] == "/test-latency"
        ):
            raise RuntimeError("The simulated-latency action is restricted to APIHighLatency on /test-latency")
        if proposal.get("action") == "stop_simulated_cpu_load" and not (
            str(incident["alert_name"] or "").casefold() == "highcpuusage"
            and str(incident["endpoint"] or "").strip()
        ):
            raise RuntimeError("The simulated CPU-load action is restricted to HighCPUUsage host incidents")
        if result.get("workflow_status") != "Awaiting Approval":
            raise RuntimeError("Remediation workflow did not pause for human approval")
        if result.get("checkpoint_id") != checkpoint_id:
            raise RuntimeError("Remediation graph returned a mismatched checkpoint identifier")

        # Persist the proposal only if this request still owns the start claim.
        with get_db_connection() as connection:
            cursor = connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Awaiting Approval',
                    remediation_action = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Starting'
                  AND remediation_thread_id = ?
            """, (
                json.dumps(proposal),
                get_current_timestamp(),
                incident_id,
                checkpoint_id,
            ))
            if cursor.rowcount != 1:
                raise RuntimeError("Could not persist the remediation proposal")

        record_incident_event_safely(
            incident_id,
            "Remediation Proposed",
            "A remediation proposal was generated and is waiting for human approval.",
            "Remediation Agent",
            metadata={"proposal": proposal, "checkpoint_id": checkpoint_id},
        )
        return {
            "incident_id": incident_id,
            "status": "Awaiting Approval",
            "proposal": proposal,
        }

    except Exception as error:
        # Make failed starts retryable; the next attempt gets a new checkpoint ID.
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Start Failed',
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Starting'
                  AND remediation_thread_id = ?
            """, (
                str(error)[:1000],
                get_current_timestamp(),
                incident_id,
                checkpoint_id,
            ))

        logger.exception("Remediation start failed for incident %s", incident_id)
        record_incident_event_safely(
            incident_id,
            "Remediation Start Failed",
            "The remediation workflow could not be started safely.",
            "Remediation System",
            metadata={"error": str(error)[:500]},
        )
        if isinstance(error, HTTPException):
            raise
        raise HTTPException(500, "Remediation workflow could not be started")


# Handle human approval, rejection, and safe workflow recovery.
@app.post("/incidents/{incident_id}/remediation/decision")
def remediation_decision_endpoint(incident_id: int, decision: str):

    # Accept only explicit human decisions.
    if decision not in {"approve", "reject"}:
        raise HTTPException(400, "Invalid decision")

    new_status = "Approved" if decision == "approve" else "Rejected"
    is_initial_decision = False
    is_verification_retry = False
    already_completed = False
    checkpoint_id = None

    # Atomically claim the decision or a retry before resuming LangGraph.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        incident = connection.execute("""
            SELECT remediation_status, remediation_resume_status,
                   verification_status, incident_status, remediation_thread_id
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if not incident:
            raise HTTPException(404, "Incident not found")

        current_status = incident["remediation_status"]
        resume_status = incident["remediation_resume_status"]
        verification_status = incident["verification_status"]
        incident_status = incident["incident_status"]
        checkpoint_id = incident["remediation_thread_id"]

        if current_status == "Awaiting Approval":
            cursor = connection.execute("""
                UPDATE incidents
                SET remediation_status = ?,
                    remediation_resume_status = 'In Progress',
                    remediation_resume_error = NULL,
                    remediation_resume_updated_at = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Awaiting Approval'
            """, (
                new_status,
                get_current_timestamp(),
                get_current_timestamp(),
                incident_id,
            ))
            if cursor.rowcount != 1:
                raise HTTPException(409, "Approval was already processed")
            is_initial_decision = True

        elif current_status == new_status:
            if resume_status == "Completed":
                already_completed = True
            elif resume_status in {"Failed", "Not Started"}:
                cursor = connection.execute("""
                    UPDATE incidents
                    SET remediation_resume_status = 'In Progress',
                        remediation_resume_error = NULL,
                        remediation_resume_updated_at = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                      AND remediation_status = ?
                      AND remediation_resume_status = ?
                """, (
                    get_current_timestamp(),
                    get_current_timestamp(),
                    incident_id,
                    new_status,
                    resume_status,
                ))
                if cursor.rowcount != 1:
                    raise HTTPException(409, "Workflow recovery was already claimed")
            elif resume_status == "In Progress":
                raise HTTPException(409, "Workflow resumption is already in progress")
            else:
                raise HTTPException(409, "Unsupported workflow recovery state")

        elif (
            current_status == "Executed"
            and decision == "approve"
            and incident_status == "Open"
            and verification_status in {"Not Verified", "Failed", "Verified"}
        ):
            retry_is_allowed = (
                resume_status in {"Failed", "Not Started"}
                or (verification_status == "Failed" and resume_status == "Completed")
            )
            if not retry_is_allowed:
                if resume_status == "In Progress":
                    raise HTTPException(409, "Recovery verification is already in progress")
                raise HTTPException(409, "Recovery verification is not eligible for retry")

            cursor = connection.execute("""
                UPDATE incidents
                SET remediation_resume_status = 'In Progress',
                    remediation_resume_error = NULL,
                    remediation_resume_updated_at = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executed'
                  AND incident_status = 'Open'
                  AND verification_status = ?
                  AND remediation_resume_status = ?
            """, (
                get_current_timestamp(),
                get_current_timestamp(),
                incident_id,
                verification_status,
                resume_status,
            ))
            if cursor.rowcount != 1:
                raise HTTPException(409, "Recovery verification retry was already claimed")
            is_verification_retry = True

        else:
            raise HTTPException(409, f"Incident already has the decision state: {current_status}")

    if already_completed:
        return {
            "incident_id": incident_id,
            "approval_decision": decision,
            "remediation_status": current_status,
            "resume_status": "Completed",
            "message": "This workflow is already complete; no further action was taken.",
        }

    try:
        if is_initial_decision:
            record_incident_event_safely(
                incident_id,
                "Approval Granted" if decision == "approve" else "Approval Rejected",
                "Human approved the proposed remediation." if decision == "approve" else "Human rejected the proposed remediation.",
                "Human",
            )
        else:
            record_incident_event_safely(
                incident_id,
                "Workflow Recovery Started",
                "Retrying recovery verification without re-executing remediation." if is_verification_retry else "Retrying the previously failed LangGraph workflow.",
                "System",
            )

        # Resume the exact checkpoint created for this proposal attempt.
        result = resume_remediation(
            incident_id,
            decision,
            checkpoint_id=checkpoint_id,
        )
        if not isinstance(result, dict):
            raise RuntimeError("LangGraph returned an invalid remediation result")

        workflow_status = result.get("workflow_status")
        final_remediation_status = None

        if workflow_status == "Recovery Verification Failed":
            final_resume_status = "Failed"
            final_resume_error = str(
                result.get("error") or "Recovery verification did not succeed."
            )[:1000]
        elif workflow_status in {"Resolved", "Rejected", "Recovery Verified - Awaiting Alert Clear"}:
            final_resume_status = "Completed"
            final_resume_error = None
        elif workflow_status == "Approved Manual Action":
            final_resume_status = "Completed"
            final_resume_error = None
            final_remediation_status = "Manual Guidance"
        else:
            raise RuntimeError(f"Unexpected remediation workflow outcome: {workflow_status}")

        # Persist manual guidance as a terminal outcome, not as a resumable approval.
        with get_db_connection() as connection:
            if final_remediation_status:
                cursor = connection.execute("""
                    UPDATE incidents
                    SET remediation_status = ?,
                        remediation_resume_status = ?,
                        remediation_resume_error = ?,
                        remediation_resume_updated_at = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                      AND remediation_resume_status = 'In Progress'
                """, (
                    final_remediation_status,
                    final_resume_status,
                    final_resume_error,
                    get_current_timestamp(),
                    get_current_timestamp(),
                    incident_id,
                ))
            else:
                cursor = connection.execute("""
                    UPDATE incidents
                    SET remediation_resume_status = ?,
                        remediation_resume_error = ?,
                        remediation_resume_updated_at = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                      AND remediation_resume_status = 'In Progress'
                """, (
                    final_resume_status,
                    final_resume_error,
                    get_current_timestamp(),
                    get_current_timestamp(),
                    incident_id,
                ))
            if cursor.rowcount != 1:
                raise RuntimeError("Could not persist workflow recovery status")

        if final_resume_status == "Completed":
            record_incident_event_safely(
                incident_id,
                "Workflow Resumed",
                "Checkpointed remediation workflow reached a terminal outcome.",
                "System",
            )
        if final_remediation_status == "Manual Guidance":
            record_incident_event_safely(
                incident_id,
                "Manual Guidance Completed",
                "Manual diagnostic guidance was approved; no automated action was executed.",
                "System",
            )

        # Report the persisted remediation state, not the pre-approval state.
        if final_remediation_status:
            persisted_remediation_status = final_remediation_status
        elif workflow_status == "Rejected":
            persisted_remediation_status = "Rejected"
        elif workflow_status in {"Resolved", "Recovery Verification Failed", "Recovery Verified - Awaiting Alert Clear"}:
            persisted_remediation_status = "Executed"
        else:
            persisted_remediation_status = new_status

        return {
            "incident_id": incident_id,
            "workflow_status": workflow_status,
            "remediation_status": persisted_remediation_status,
            "approval_decision": result.get("approval_decision"),
            "resume_status": final_resume_status,
            "message": (
                "Recovery verification failed. The remediation action was not repeated; verification can be retried."
                if final_resume_status == "Failed"
                else (
                    "Manual diagnostic guidance was approved. No automated action was executed."
                    if workflow_status == "Approved Manual Action"
                    else (
                        "Recovery is verified; the incident remains open until Alertmanager clears the alert."
                        if workflow_status == "Recovery Verified - Awaiting Alert Clear"
                        else "Remediation workflow completed."
                    )
                )
            ),
        }

    except Exception as error:
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_resume_status = 'Failed',
                    remediation_resume_error = ?,
                    remediation_resume_updated_at = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_resume_status = 'In Progress'
            """, (
                str(error)[:1000],
                get_current_timestamp(),
                get_current_timestamp(),
                incident_id,
            ))

        logger.exception("Workflow resumption failed for incident %s", incident_id)
        record_incident_event_safely(
            incident_id,
            "Workflow Recovery Failed",
            f"LangGraph workflow resumption failed: {str(error)[:500]}",
            "System",
        )
        raise HTTPException(
            500,
            "Decision was recorded, but workflow resumption failed. The same decision can be retried when safe.",
        )


# Execute the approved PostgreSQL restart remediation.
@app.post("/internal/remediation/restart-postgres")
def restart_postgres_remediation(payload: dict = Body(...)):

    # Read and validate the requested incident and action.
    incident_id = payload.get("incident_id")
    action = payload.get("approved_action")
    if not isinstance(incident_id, int) or isinstance(incident_id, bool):
        raise HTTPException(400, "Invalid incident ID")
    if action != "restart_postgres_container":
        raise HTTPException(400, "Remediation action not allowed")

    # Load the incident and its persisted approved proposal.
    with get_db_connection() as connection:
        incident = connection.execute("""
            SELECT alert_name, alert_payload, endpoint, investigation_status,
                   incident_status, alert_status, remediation_status,
                   remediation_action, remediation_result, report, updated_at
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

    if not incident:
        raise HTTPException(404, "Incident not found")

    # Make execution idempotent if the Docker restart already completed.
    if incident["remediation_status"] == "Executed":
        try:
            previous_result = json.loads(incident["remediation_result"] or "{}")
        except (json.JSONDecodeError, TypeError):
            previous_result = {}
        return {
            "incident_id": incident_id,
            **previous_result,
            "already_executed": True,
        }

    # Require the persisted proposal to be the exact supported action.
    try:
        saved_proposal = json.loads(incident["remediation_action"] or "{}")
    except (json.JSONDecodeError, TypeError):
        saved_proposal = {}
    if (
        saved_proposal.get("action") != action
        or saved_proposal.get("execution_supported") is not True
        or saved_proposal.get("requires_approval") is not True
    ):
        raise HTTPException(403, "The stored proposal does not authorize this executable action")

    # Recover alert identity from the saved payload for older records.
    alert_name = incident["alert_name"] or ""
    if not alert_name:
        try:
            saved_alert = json.loads(incident["alert_payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            saved_alert = {}
        labels = saved_alert.get("labels", {}) if isinstance(saved_alert, dict) else {}
        if isinstance(labels, dict):
            alert_name = labels.get("alertname", "") or ""

    # Re-check alert identity and all safety conditions immediately before execution.
    # ApplicationHTTP500 is allowed here only for the database-backed /api/orders
    # route; synthetic /test-error incidents can never restart PostgreSQL.
    is_postgres_alert = alert_name.casefold() == "postgresqldown"
    is_orders_http500 = (
        alert_name.casefold() == "applicationhttp500"
        and incident["endpoint"] == "/api/orders"
    )
    if not (is_postgres_alert or is_orders_http500):
        raise HTTPException(
            409,
            "This alert type and endpoint are not authorized for PostgreSQL recovery",
        )
    if (
        incident["endpoint"] != "/api/orders"
        or incident["investigation_status"] != "Completed"
        or incident["incident_status"] != "Open"
        or not report_has_accepted_decision(incident["report"])
    ):
        raise HTTPException(409, "Incident is no longer eligible for PostgreSQL remediation")
    # A recent Executing state belongs to a live request, not crash recovery.
    if incident["remediation_status"] == "Executing":
        try:
            execution_age = (
                datetime.now(timezone.utc)
                - datetime.fromisoformat(incident["updated_at"])
            ).total_seconds()
        except (TypeError, ValueError):
            execution_age = 0
        if execution_age < 60:  # Docker's command timeout is 45 seconds.
            raise HTTPException(409, "PostgreSQL restart is already in progress")

    # Reconcile an interrupted restart from live health; never repeat Docker blindly.
    if incident["remediation_status"] in {"Executing", "Execution Uncertain"}:
        if not check_postgres_availability():
            with get_db_connection() as connection:
                connection.execute("""
                    UPDATE incidents SET remediation_status = 'Execution Uncertain',
                        updated_at = ?
                    WHERE incident_id = ?
                      AND remediation_status IN ('Executing', 'Execution Uncertain')
                """, (get_current_timestamp(), incident_id))
            raise HTTPException(409, "Restart outcome remains uncertain; Docker restart was not repeated")
        result = {
            "action": action,
            "execution_status": "Executed",
            "container": "sre-postgres",
            "reconciled": True,
        }
        with get_db_connection() as connection:
            cursor = connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Executed', remediation_result = ?,
                    remediation_resume_error = NULL, updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status IN ('Executing', 'Execution Uncertain')
            """, (json.dumps(result), get_current_timestamp(), incident_id))
            if cursor.rowcount != 1:
                raise HTTPException(409, "Remediation state changed during recovery")
            _insert_incident_event(
                connection, incident_id, "Remediation Reconciled",
                "PostgreSQL was healthy after an interrupted restart; no second restart was issued.",
                "Remediation System", metadata=result,
            )
        return {"incident_id": incident_id, **result}

    if str(incident["alert_status"] or "").casefold() != "firing":
        raise HTTPException(409, "Incident alert is no longer firing; restart was skipped")
    if incident["remediation_status"] != "Approved":
        raise HTTPException(403, "Human approval is required")
    if check_postgres_availability():
        raise HTTPException(409, "PostgreSQL is already healthy; the restart was safely skipped")

    # Atomically claim execution after all live safety checks pass.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("""
            SELECT remediation_status
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()
        if not current:
            raise HTTPException(404, "Incident not found")
        if current["remediation_status"] == "Executed":
            return {"incident_id": incident_id, "execution_status": "Executed", "already_executed": True}
        if current["remediation_status"] != "Approved":
            raise HTTPException(409, "Remediation is already running or the approval state changed")

        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executing',
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND investigation_status = 'Completed'
              AND incident_status = 'Open'
              AND alert_status = 'Firing'
              AND remediation_status = 'Approved'
        """, (get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation execution was already claimed")

        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Started",
            "Approved PostgreSQL container restart execution started.",
            "Remediation System",
            metadata={"action": action, "container": "sre-postgres"},
        )

    # Require a dedicated credential and call only the fixed restart-proxy endpoint.
    if not DOCKER_RESTART_PROXY_URL or not DOCKER_RESTART_PROXY_TOKEN:
        error_detail = "Restricted Docker restart proxy is not configured."
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Approved',
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executing'
            """, (error_detail, get_current_timestamp(), incident_id))
        record_incident_event_safely(
            incident_id,
            "Remediation Failed",
            error_detail,
            "Remediation System",
        )
        raise HTTPException(503, error_detail)

    try:
        # The proxy accepts only this action and the fixed sre-postgres target.
        proxy_response = requests.post(
            DOCKER_RESTART_PROXY_URL,
            json={
                "incident_id": incident_id,
                "approved_action": action,
            },
            headers={"Authorization": f"Bearer {DOCKER_RESTART_PROXY_TOKEN}"},
            timeout=(5, 50),
        )
        proxy_response.raise_for_status()
        proxy_payload = proxy_response.json()
        if (
            proxy_payload.get("execution_status") != "Executed"
            or proxy_payload.get("container") != "sre-postgres"
        ):
            raise RuntimeError("The restricted proxy did not confirm the expected PostgreSQL restart.")

    except (requests.RequestException, ValueError, RuntimeError) as error:
        response_status = getattr(getattr(error, "response", None), "status_code", None)
        error_detail = str(error).strip()[:1000] or "The restricted proxy returned an invalid response."
        # Network failures, timeouts, malformed success replies and proxy/server errors
        # may occur after Docker accepted the request; never issue a blind second restart.
        execution_uncertain = (
            response_status is None
            or response_status >= 500
            or isinstance(error, (requests.Timeout, ValueError, RuntimeError))
        )
        if execution_uncertain:
            uncertain_result = {
                "action": action,
                "execution_status": "Uncertain",
                "container": "sre-postgres",
                "error": error_detail,
            }
            next_status = "Execution Uncertain"
            saved_result = json.dumps(uncertain_result)
            event_type = "Remediation Execution Uncertain"
            response_code = 504
        else:
            next_status = "Approved"
            saved_result = None
            event_type = "Remediation Failed"
            response_code = 502

        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = ?,
                    remediation_result = ?,
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executing'
            """, (
                next_status,
                saved_result,
                error_detail,
                get_current_timestamp(),
                incident_id,
            ))
        record_incident_event_safely(
            incident_id,
            event_type,
            error_detail,
            "Remediation System",
            metadata={"action": action, "container": "sre-postgres", "execution_status": next_status},
        )
        raise HTTPException(
            response_code,
            (
                "PostgreSQL restart outcome is uncertain; it will not be repeated automatically. "
                "Check container and database health before retrying."
                if execution_uncertain
                else "PostgreSQL restart was not confirmed; the approved action remains retryable."
            ),
        ) from error

    result = {
        "action": action,
        "execution_status": "Executed",
        "container": "sre-postgres",
        "docker_output": str(proxy_payload.get("docker_output") or "Docker Engine confirmed the restart."),
    }

    # Persist the actual command result before the graph starts verification.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executed',
                remediation_result = ?,
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND remediation_status = 'Executing'
        """, (json.dumps(result), get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation state changed unexpectedly after Docker execution")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Executed",
            "Approved PostgreSQL container restart was executed.",
            "Remediation System",
            metadata=result,
        )

    logger.info("PostgreSQL container restart executed for incident %s", incident_id)
    return {"incident_id": incident_id, **result}


# Execute the approved, narrowly scoped /test-error remediation action.
@app.post("/internal/remediation/disable-test-fault")
def disable_test_fault_remediation(payload: dict = Body(...)):
    # Accept only the fixed action identifier and a valid incident ID.
    incident_id = payload.get("incident_id")
    action = payload.get("approved_action")
    if not isinstance(incident_id, int) or isinstance(incident_id, bool):
        raise HTTPException(400, "Invalid incident ID")
    if action != "disable_simulated_test_fault":
        raise HTTPException(400, "Remediation action not allowed")

    # Load the persisted incident proposal and approval state.
    with get_db_connection() as connection:
        incident = connection.execute("""
            SELECT alert_name, endpoint, investigation_status, incident_status,
                   alert_status, remediation_status, remediation_action,
                   remediation_result, report
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

    if not incident:
        raise HTTPException(404, "Incident not found")

    # Confirm the saved proposal authorizes exactly this action.
    try:
        saved_proposal = json.loads(incident["remediation_action"] or "{}")
    except (json.JSONDecodeError, TypeError):
        saved_proposal = {}
    if (
        saved_proposal.get("action") != action
        or saved_proposal.get("execution_supported") is not True
        or saved_proposal.get("requires_approval") is not True
    ):
        raise HTTPException(403, "The stored proposal does not authorize this executable action")

    # Restrict the action to the synthetic HTTP 500 endpoint, never a production route.
    if not (
        str(incident["alert_name"] or "").casefold() == "applicationhttp500"
        and incident["endpoint"] == "/test-error"
    ):
        raise HTTPException(409, "This action is restricted to ApplicationHTTP500 on /test-error")

    # Make a completed execution idempotent without disabling anything a second time.
    if incident["remediation_status"] == "Executed":
        try:
            previous_result = json.loads(incident["remediation_result"] or "{}")
        except (json.JSONDecodeError, TypeError):
            previous_result = {}
        return {"incident_id": incident_id, **previous_result, "already_executed": True}

    # Revalidate the investigation, alert episode, approval, and report immediately before execution.
    # The /test-error alert may already be Cleared because its Prometheus lookback window expired
    # while the persisted simulated fault is still active and this exact proposal awaits approval.
    # Allow Firing or Cleared only for this dedicated /test-error action; PostgreSQL guards remain strict.
    current_alert_status = str(incident["alert_status"] or "").casefold()
    if (
        incident["investigation_status"] != "Completed"
        or incident["incident_status"] != "Open"
        or current_alert_status not in {"firing", "cleared"}
        or incident["remediation_status"] != "Approved"
        or not report_has_accepted_decision(incident["report"])
    ):
        raise HTTPException(409, "Incident is no longer eligible for approved test-fault remediation")
    if not is_simulated_test_fault_active():
        raise HTTPException(409, "The simulated fault is already disabled; no execution was performed")

    # Atomically claim this execution so duplicate approvals cannot run it twice.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executing',
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND remediation_status = 'Approved'
              AND incident_status = 'Open'
              AND alert_status IN ('Firing', 'Cleared')
        """, (get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation execution was already claimed or approval state changed")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Started",
            "Human-approved simulated /test-error fault disable action started.",
            "Remediation System",
            metadata={"action": action, "scope": "simulated /test-error fault only"},
        )

    # Perform only the fixed state change described by the approved proposal.
    try:
        set_simulated_test_fault_active(False)
        fault_active = is_simulated_test_fault_active()
        endpoint_response = test_error()
        endpoint_healthy = (
            not fault_active
            and isinstance(endpoint_response, dict)
            and endpoint_response.get("status") == "healthy"
        )
        if not endpoint_healthy:
            raise RuntimeError("The simulated fault did not transition to a healthy endpoint state")
    except Exception as error:
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Approved',
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executing'
            """, (str(error)[:1000], get_current_timestamp(), incident_id))
        record_incident_event_safely(
            incident_id,
            "Remediation Failed",
            f"Approved simulated test-fault remediation failed: {str(error)[:500]}",
            "Remediation System",
        )
        raise HTTPException(500, "Approved simulated-fault remediation failed and remains retryable") from error

    result = {
        "action": action,
        "execution_status": "Executed",
        "fault_active": False,
        "endpoint": "/test-error",
        "endpoint_status": "Healthy",
    }

    # Persist the action result before the graph performs independent verification.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executed',
                remediation_result = ?,
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND remediation_status = 'Executing'
        """, (json.dumps(result), get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation state changed unexpectedly after execution")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Executed",
            "Approved action disabled the simulated /test-error fault; the endpoint returned its healthy response.",
            "Remediation System",
            metadata=result,
        )

    logger.info("Approved simulated test-fault remediation executed for incident %s", incident_id)
    return {"incident_id": incident_id, **result}


# Execute only the approved simulated API-latency disable action.
@app.post("/internal/remediation/disable-simulated-latency")
def disable_simulated_latency_remediation(payload: dict = Body(...)):
    # Validate the incident identifier and the fixed action name.
    incident_id = payload.get("incident_id")
    action = payload.get("approved_action")
    if not isinstance(incident_id, int) or isinstance(incident_id, bool):
        raise HTTPException(400, "Invalid incident ID")
    if action != "disable_simulated_api_latency_fault":
        raise HTTPException(400, "Remediation action not allowed")

    # Retrieve the incident's stored proposal, approval state, and evidence.
    with get_db_connection() as connection:
        incident = connection.execute("""
            SELECT alert_name, endpoint, investigation_status, incident_status,
                   alert_status, remediation_status, remediation_action,
                   remediation_result, report
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

    if not incident:
        raise HTTPException(404, "Incident not found")

    # Confirm that the stored, human-approved proposal authorizes this exact action.
    try:
        saved_proposal = json.loads(incident["remediation_action"] or "{}")
    except (json.JSONDecodeError, TypeError):
        saved_proposal = {}
    if (
        saved_proposal.get("action") != action
        or saved_proposal.get("execution_supported") is not True
        or saved_proposal.get("requires_approval") is not True
    ):
        raise HTTPException(403, "The stored proposal does not authorize this executable action")

    # Restrict execution to the dedicated synthetic latency endpoint.
    if not (
        str(incident["alert_name"] or "").casefold() == "apihighlatency"
        and incident["endpoint"] == "/test-latency"
    ):
        raise HTTPException(409, "This action is restricted to APIHighLatency on /test-latency")

    # Return the original result if the action has already executed.
    if incident["remediation_status"] == "Executed":
        try:
            previous_result = json.loads(incident["remediation_result"] or "{}")
        except (json.JSONDecodeError, TypeError):
            previous_result = {}
        return {"incident_id": incident_id, **previous_result, "already_executed": True}

    # Recheck approval and the accepted investigation immediately before execution.
    current_alert_status = str(incident["alert_status"] or "").casefold()
    if (
        incident["investigation_status"] != "Completed"
        or incident["incident_status"] != "Open"
        or current_alert_status not in {"firing", "cleared"}
        or incident["remediation_status"] != "Approved"
        or not report_has_accepted_decision(incident["report"])
    ):
        raise HTTPException(409, "Incident is no longer eligible for approved API-latency remediation")
    if not is_simulated_api_latency_active():
        raise HTTPException(409, "The simulated API latency is already disabled")

    # Atomically claim the action so simultaneous approval requests cannot execute twice.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executing',
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND investigation_status = 'Completed'
              AND remediation_status = 'Approved'
              AND incident_status = 'Open'
              AND alert_status IN ('Firing', 'Cleared')
        """, (get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation execution was already claimed or approval state changed")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Started",
            "Human-approved simulated API-latency disable action started.",
            "Remediation System",
            metadata={"action": action, "scope": "simulated /test-latency delay only"},
        )

    # Disable only the persisted synthetic latency switch and verify the endpoint state.
    try:
        set_simulated_api_latency_active(False)
        endpoint_response = test_latency()
        latency_disabled = (
            not is_simulated_api_latency_active()
            and isinstance(endpoint_response, dict)
            and endpoint_response.get("status") == "healthy"
            and endpoint_response.get("simulated_latency_active") is False
            and endpoint_response.get("applied_delay_seconds") == 0.0
        )
        if not latency_disabled:
            raise RuntimeError("The simulated API latency did not transition to the healthy state")
    except Exception as error:
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Approved',
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executing'
            """, (str(error)[:1000], get_current_timestamp(), incident_id))
        record_incident_event_safely(
            incident_id,
            "Remediation Failed",
            f"Approved simulated API-latency remediation failed: {str(error)[:500]}",
            "Remediation System",
        )
        raise HTTPException(500, "Approved API-latency remediation failed and remains retryable") from error

    result = {
        "action": action,
        "execution_status": "Executed",
        "latency_fault_active": False,
        "endpoint": "/test-latency",
        "endpoint_status": "Healthy",
    }

    # Persist execution before the separate recovery-verification graph node runs.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executed',
                remediation_result = ?,
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND remediation_status = 'Executing'
        """, (json.dumps(result), get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation state changed unexpectedly after execution")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Executed",
            "Approved action disabled the simulated /test-latency delay; the endpoint returned its healthy response.",
            "Remediation System",
            metadata=result,
        )

    logger.info("Approved simulated API-latency remediation executed for incident %s", incident_id)
    return {"incident_id": incident_id, **result}


# Enable the simulated API-latency condition for a controlled demonstration.
@app.post("/internal/simulated-latency/enable")
def enable_simulated_api_latency():
    # Do not create a second simulation while the previous latency incident is open.
    with get_db_connection() as connection:
        active_latency_incident = connection.execute("""
            SELECT incident_id
            FROM incidents
            WHERE lower(COALESCE(alert_name, '')) = 'apihighlatency'
              AND endpoint = '/test-latency'
              AND incident_status = 'Open'
            ORDER BY incident_id DESC
            LIMIT 1
        """).fetchone()

    if active_latency_incident:
        raise HTTPException(409,
            f"API-latency incident {active_latency_incident['incident_id']} is still open; resolve it before starting another simulation.")

    set_simulated_api_latency_active(True)
    return {
        "status": "enabled",
        "simulated_api_latency_active": True,
        "message": "The /test-latency endpoint will now respond slowly until approved remediation disables it."
    }


# Allow a manual reset only when no open latency incident is awaiting recovery.
@app.post("/internal/simulated-latency/disable")
def disable_simulated_api_latency():
    with get_db_connection() as connection:
        active_latency_incident = connection.execute("""
            SELECT incident_id, remediation_status
            FROM incidents
            WHERE lower(COALESCE(alert_name, '')) = 'apihighlatency'
              AND endpoint = '/test-latency'
              AND incident_status = 'Open'
              AND remediation_status != 'Executed'
            ORDER BY incident_id DESC
            LIMIT 1
        """).fetchone()

    # Do not bypass an open incident's approval-gated remediation.
    if active_latency_incident:
        raise HTTPException(409,
            f"API-latency incident {active_latency_incident['incident_id']} is still open; use its approved remediation.")

    set_simulated_api_latency_active(False)
    return {
        "status": "disabled",
        "simulated_api_latency_active": False,
        "message": "The simulated /test-latency delay is disabled."
    }


# Execute only the approved action that stops this application's CPU simulation.
@app.post("/internal/remediation/stop-simulated-cpu-load")
def stop_simulated_cpu_load_remediation(payload: dict = Body(...)):
    # Validate the incident identifier and fixed action name.
    incident_id = payload.get("incident_id")
    action = payload.get("approved_action")
    if not isinstance(incident_id, int) or isinstance(incident_id, bool):
        raise HTTPException(400, "Invalid incident ID")
    if action != "stop_simulated_cpu_load":
        raise HTTPException(400, "Remediation action not allowed")

    # Read the incident's approved proposal and current lifecycle state.
    with get_db_connection() as connection:
        incident = connection.execute("""
            SELECT alert_name, endpoint, investigation_status, incident_status,
                   alert_status, remediation_status, remediation_action,
                   remediation_result, report
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

    if not incident:
        raise HTTPException(404, "Incident not found")

    # Confirm that the stored human-approved proposal authorizes this exact action.
    try:
        saved_proposal = json.loads(incident["remediation_action"] or "{}")
    except (json.JSONDecodeError, TypeError):
        saved_proposal = {}
    if (
        saved_proposal.get("action") != action
        or saved_proposal.get("execution_supported") is not True
        or saved_proposal.get("requires_approval") is not True
    ):
        raise HTTPException(403, "The stored proposal does not authorize this executable action")

    # Restrict this action to host CPU incidents created from HighCPUUsage.
    if str(incident["alert_name"] or "").casefold() != "highcpuusage":
        raise HTTPException(409, "This action is restricted to HighCPUUsage incidents")

    # Return the original result if this approved action already executed.
    if incident["remediation_status"] == "Executed":
        try:
            previous_result = json.loads(incident["remediation_result"] or "{}")
        except (json.JSONDecodeError, TypeError):
            previous_result = {}
        return {"incident_id": incident_id, **previous_result, "already_executed": True}

    # Recheck approval and accepted investigation immediately before execution.
    current_alert_status = str(incident["alert_status"] or "").casefold()
    if (
        incident["investigation_status"] != "Completed"
        or incident["incident_status"] != "Open"
        or current_alert_status not in {"firing", "cleared"}
        or incident["remediation_status"] != "Approved"
        or not report_has_accepted_decision(incident["report"])
    ):
        raise HTTPException(409, "Incident is no longer eligible for approved CPU-load remediation")
    # An inactive workload is acceptable only after this HighCPUUsage alert episode
    # has cleared. The fixed action is idempotent and touches this app's workers only.
    simulation_active_before_execution = is_simulated_cpu_load_active()
    if not simulation_active_before_execution and current_alert_status != "cleared":
        raise HTTPException(
            409,
            "The simulated CPU load is inactive but the HighCPUUsage alert has not cleared",
        )

    # Atomically claim execution so duplicate approval requests cannot run twice.
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executing',
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND investigation_status = 'Completed'
              AND remediation_status = 'Approved'
              AND incident_status = 'Open'
              AND alert_status IN ('Firing', 'Cleared')
        """, (get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation execution was already claimed or approval state changed")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Started",
            "Human-approved confirmation/stop of the controlled CPU-load simulation started.",
            "Remediation System",
            metadata={"action": action, "scope": "simulated CPU workload only"},
        )

    # Stop only the worker threads owned by this application's CPU simulation.
    try:
        stop_result = stop_simulated_cpu_load()
        if not stop_result.get("stopped") or stop_result.get("simulated_cpu_load_active") is not False:
            raise RuntimeError("The controlled CPU-load workers did not stop within the safety timeout")
    except Exception as error:
        with get_db_connection() as connection:
            connection.execute("""
                UPDATE incidents
                SET remediation_status = 'Approved',
                    remediation_resume_error = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND remediation_status = 'Executing'
            """, (str(error)[:1000], get_current_timestamp(), incident_id))
        record_incident_event_safely(
            incident_id,
            "Remediation Failed",
            f"Approved CPU-load remediation failed: {str(error)[:500]}",
            "Remediation System",
        )
        raise HTTPException(500, "Approved CPU-load remediation failed and remains retryable") from error

    # Persist the execution result before the separate recovery-verification node runs.
    result = {
        "action": action,
        "execution_status": "Executed",
        "simulated_cpu_load_active": False,
        "workers_remaining": stop_result.get("workers_remaining", 0),
        "already_stopped_before_approval": not simulation_active_before_execution,
        "host_instance": incident["endpoint"],
    }
    with get_db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE incidents
            SET remediation_status = 'Executed',
                remediation_result = ?,
                remediation_resume_error = NULL,
                updated_at = ?
            WHERE incident_id = ?
              AND remediation_status = 'Executing'
        """, (json.dumps(result), get_current_timestamp(), incident_id))
        if cursor.rowcount != 1:
            raise HTTPException(409, "Remediation state changed unexpectedly after CPU-load execution")
        _insert_incident_event(
            connection,
            incident_id,
            "Remediation Executed",
            "Approved action stopped only the application's controlled CPU-load workers.",
            "Remediation System",
            metadata=result,
        )

    logger.info("Approved simulated CPU-load remediation executed for incident %s", incident_id)
    return {"incident_id": incident_id, **result}


# Start the controlled host CPU-load simulation for the HighCPUUsage demonstration.
@app.post("/internal/simulated-cpu/enable")
def enable_simulated_cpu_load():
    # Prevent a second CPU demonstration while a previous host CPU incident is still open.
    with get_db_connection() as connection:
        active_cpu_incident = connection.execute("""
            SELECT incident_id
            FROM incidents
            WHERE lower(COALESCE(alert_name, '')) = 'highcpuusage'
              AND incident_status = 'Open'
            ORDER BY incident_id DESC
            LIMIT 1
        """).fetchone()

    if active_cpu_incident:
        raise HTTPException(409,
            f"HighCPUUsage incident {active_cpu_incident['incident_id']} is still open; resolve it before starting another CPU simulation.")

    # Start the fixed-duration CPU workload without accepting user-supplied commands or worker counts.
    try:
        result = start_simulated_cpu_load()
    except RuntimeError as error:
        raise HTTPException(409, str(error)) from error

    logger.warning(
        "Controlled CPU-load simulation enabled: workers=%s duration_seconds=%s duty_cycle_percent=%s",
        result["worker_count"],
        result["maximum_duration_seconds"],
        result["duty_cycle_percent"],
    )
    return result


# Expose a read-only status endpoint for the controlled CPU demonstration.
@app.get("/internal/simulated-cpu/status")
def get_simulated_cpu_load_status():
    with CPU_LOAD_LOCK:
        workers = list(CPU_LOAD_WORKER_THREADS)
        manager_alive = bool(CPU_LOAD_MANAGER_THREAD and CPU_LOAD_MANAGER_THREAD.is_alive())

    return {
        "simulated_cpu_load_active": is_simulated_cpu_load_active(),
        "manager_running": manager_alive,
        "workers_running": sum(worker.is_alive() for worker in workers),
        "maximum_duration_seconds": CPU_LOAD_MAX_DURATION_SECONDS,
        "duty_cycle_percent": int(CPU_LOAD_DUTY_CYCLE * 100),
    }


# Provide an emergency stop that remains available even when an incident is open.
@app.post("/internal/simulated-cpu/emergency-stop")
def emergency_stop_simulated_cpu_load():
    result = stop_simulated_cpu_load()
    logger.warning("Emergency stop requested for simulated CPU load: %s", result)
    return {
        "status": "stopped" if result["stopped"] else "stopping",
        **result,
        "message": "The controlled CPU workload has been stopped or is shutting down.",
    }


# Re-enable the simulated fault for a new demonstration run.
@app.post("/internal/simulated-fault/enable")
def enable_simulated_test_fault():

    # Persist the state so all application workers observe the same value.
    set_simulated_test_fault_active(True)

    return {
        "status": "enabled",
        "test_fault_active": True,
        "message": "The simulated /test-error fault is active again"
    }

@app.post("/internal/simulated-fault/disable")
def disable_simulated_test_fault():

    # Do not let the general maintenance route bypass an open test incident's approval.
    with get_db_connection() as connection:
        active_test_incident = connection.execute("""
            SELECT incident_id, remediation_status
            FROM incidents
            WHERE lower(COALESCE(alert_name, '')) = 'applicationhttp500'
              AND endpoint = '/test-error'
              AND incident_status = 'Open'
              AND remediation_status != 'Executed'
            ORDER BY incident_id DESC
            LIMIT 1
        """).fetchone()

    if active_test_incident and active_test_incident["remediation_status"] != "Executed":
        raise HTTPException(
            409,
            "An active /test-error incident must be recovered through its approved remediation workflow",
        )

    # Disable only when no active test incident is awaiting approved remediation.
    set_simulated_test_fault_active(False)

    return {
        "status": "disabled",
        "test_fault_active": False,
        "message": "The simulated /test-error fault is disabled"
    }


# Return the latest investigation.
@app.get("/investigations/latest")
def get_latest_investigation():

    with get_db_connection() as connection:

        # Retrieve the latest incident.
        incident = connection.execute("""
            SELECT
                incident_id,
                investigation_status,
                incident_status,
                alert_status,
                remediation_status,
                verification_status,
                report,
                updated_at
            FROM incidents
            ORDER BY incident_id DESC
            LIMIT 1
        """).fetchone()

        # Return the default state if no incidents exist.
        if not incident:
            return {
                "status": "Waiting",
                "investigation_status": "Waiting",
                "incident_status": None,
                "alert_status": None,
                "result": None,
                "incident_id": None,
            }

        # Return the independent incident states.
        return {
            "status": incident["investigation_status"],
            "investigation_status": incident["investigation_status"],
            "incident_status": incident["incident_status"],
            "alert_status": incident["alert_status"],
            "remediation_status": incident["remediation_status"],
            "verification_status": incident["verification_status"],
            "result": incident["report"],
            "incident_id": incident["incident_id"],
            "updated_at": incident["updated_at"],
        }


# Return the chronological audit timeline for one incident.
@app.get("/incidents/{incident_id}/events")
def get_incident_events(incident_id: int):

    with get_db_connection() as connection:

        # Confirm that the incident exists.
        incident = connection.execute(
            "SELECT incident_id FROM incidents WHERE incident_id = ?",
            (incident_id,)
        ).fetchone()

        if not incident:
            raise HTTPException(404, "Incident not found")

        # Retrieve timeline events from oldest to newest.
        rows = connection.execute("""
            SELECT
                event_id,
                event_type,
                description,
                actor,
                metadata,
                timestamp
            FROM incident_events
            WHERE incident_id = ?
            ORDER BY timestamp ASC, event_id ASC
        """, (incident_id,)).fetchall()

    # Convert database rows into API-friendly dictionaries.
    events = []

    for row in rows:
        event = dict(row)

        # Preserve the event even if an older metadata field is malformed.
        try:
            event["metadata"] = json.loads(event["metadata"] or "{}")
        except (json.JSONDecodeError, TypeError):
            event["metadata"] = {}

        events.append(event)

    return {
        "incident_id": incident_id,
        "total": len(events),
        "events": events
    }


# Expose the complete incident history to the dashboard.
@app.get("/incidents")
def get_incidents():
    # Capture each stage so occasional slow responses can be attributed precisely.
    endpoint_started = time.perf_counter()

    # Synchronize alert lifecycle and investigation-quality state before display.
    lifecycle_started = time.perf_counter()
    reconcile_incident_lifecycle_states()
    lifecycle_seconds = time.perf_counter() - lifecycle_started

    quality_started = time.perf_counter()
    reconcile_unaccepted_investigations()
    quality_seconds = time.perf_counter() - quality_started

    # Measure the database fetch separately from conversion and response building.
    db_read_started = time.perf_counter()
    with get_db_connection() as connection:

        # Retrieve incidents with newest records first.
        query_started = time.perf_counter()
        rows = connection.execute("""
            SELECT *
            FROM incidents
            ORDER BY incident_id DESC
        """).fetchall()
        db_query_seconds = time.perf_counter() - query_started

        # Store converted incident records.
        conversion_started = time.perf_counter()
        incidents = []

        for row in rows:

            # Convert the database row into a dictionary.
            incident = dict(row)

            # Convert stored alert JSON back into an object.
            try:
                incident["alert_payload"] = (
                    json.loads(incident["alert_payload"])
                    if incident["alert_payload"]
                    else None
                )

            except json.JSONDecodeError:
                # Preserve the record if an old payload is malformed.
                incident["alert_payload"] = None

            # Provide safe defaults for independent status fields.
            incident["investigation_status"] = (
                incident.get("investigation_status") or "Pending"
            )

            incident["incident_status"] = (
                incident.get("incident_status") or "Open"
            )

            incident["alert_status"] = (
                incident.get("alert_status") or "Firing"
            )

            incident["remediation_status"] = (
                incident.get("remediation_status") or "Not Performed"
            )

            incident["verification_status"] = (
                incident.get("verification_status") or "Not Verified"
            )

            # Add the incident to the response.
            incidents.append(incident)

        conversion_seconds = time.perf_counter() - conversion_started

    db_read_seconds = time.perf_counter() - db_read_started

    # Build the API response and record the endpoint's measured stage timings.
    response_build_started = time.perf_counter()
    response_payload = {
        "total": len(incidents),
        "incidents": incidents,
    }
    response_build_seconds = time.perf_counter() - response_build_started
    endpoint_seconds = time.perf_counter() - endpoint_started

    logger.info(
        "incident_timing stage=get_incidents lifecycle=%.4fs "
        "investigation_quality=%.4fs db_query=%.4fs conversion=%.4fs "
        "db_read_total=%.4fs response_build=%.4fs endpoint_before_send=%.4fs "
        "incidents=%s",
        lifecycle_seconds,
        quality_seconds,
        db_query_seconds,
        conversion_seconds,
        db_read_seconds,
        response_build_seconds,
        endpoint_seconds,
        len(incidents),
    )

    # Return the complete incident history without altering its response schema.
    return response_payload
