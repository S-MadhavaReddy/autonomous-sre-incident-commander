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

# Import pytest and mock helpers for a deterministic regression test.
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest

# Import the existing remediation workflow after test database isolation is configured.
import remediation_graph as remediation


def test_rejection_after_approval():
    # Use a synthetic identifier; the mocked checkpoint prevents any real incident lookup.
    incident_id = (uuid.uuid4().int % 1_000_000_000) + 1
    checkpoint_id = "pytest-approval-conflict"

    # Simulate a checkpoint that already contains an approval decision.
    saved_snapshot = SimpleNamespace(
        values={"approval_decision": {"decision": "approve"}},
        next=("execute_remediation",),
    )

    # Rejecting after approval must fail before any workflow node or external action runs.
    with patch.object(
        remediation.remediation_graph,
        "get_state",
        return_value=saved_snapshot,
    ) as mocked_get_state:
        with pytest.raises(ValueError, match="already recorded decision"):
            remediation.resume_remediation(
                incident_id=incident_id,
                decision="reject",
                checkpoint_id=checkpoint_id,
            )

    # Confirm the safety check read only the synthetic checkpoint configuration.
    mocked_get_state.assert_called_once_with(
        remediation.get_config(incident_id, checkpoint_id)
    )
