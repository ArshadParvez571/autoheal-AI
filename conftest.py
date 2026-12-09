"""Shared pytest safety net: no test may send a real OpenRouter request.

``agent_controller.client`` is built from ``.env`` at import time, so on a
machine with an API key any test that forgets to patch it could reach the real
model. This fixture replaces it with None for every test; tests that need an AI
reply still patch it with their own fake client, which takes precedence.
"""

from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _no_real_ai_client():
    from agent import agent_controller
    with patch.object(agent_controller, "client", None):
        yield


@pytest.fixture(autouse=True)
def _no_real_service_inventory():
    """No test may read the real Windows service list through the health report.

    Tests that need inventory data patch it themselves, which takes precedence.
    """
    from monitoring import system_health_report
    empty = {"read_only": True, "services": [], "summary": {}, "sources": {}, "errors": []}
    from dashboard import os_repairs
    os_repairs.clear_service_running_history()
    with patch.object(system_health_report, "get_windows_service_inventory", return_value=empty):
        yield
    os_repairs.clear_service_running_history()


@pytest.fixture(autouse=True)
def _no_real_service_start_state():
    """No test may read the live service list from the executor or write the real
    logs/service_start_failures.json. Tests that need either patch it themselves."""
    import tempfile
    from pathlib import Path
    from healing import os_service_healing, service_start_memory
    empty = {"read_only": True, "services": [], "summary": {}, "sources": {}, "errors": []}
    with tempfile.TemporaryDirectory(prefix="autoheal_start_memory_") as folder:
        with patch.object(service_start_memory, "MEMORY_PATH",
                          Path(folder) / "service_start_failures.json"), \
                patch.object(os_service_healing, "_read_service_inventory", return_value=empty):
            yield


@pytest.fixture(autouse=True)
def _no_real_dism_check():
    """No test may run DISM /CheckHealth through the health report.

    Tests of the monitor itself call ``os_integrity_monitor`` directly with fakes.
    """
    from monitoring import system_health_report
    unavailable = {"status": "unavailable", "reason": "Not checked in tests.", "checked": False,
                   "errors": []}
    with patch.object(system_health_report, "get_component_store_health", return_value=unavailable):
        yield


@pytest.fixture(autouse=True)
def _no_real_device_inventory():
    """No test may run the real PnPUtil device inventory through the health report.

    Tests of the inventory itself call ``os_device_health`` directly with fakes.
    """
    from monitoring import system_health_report
    empty = {"read_only": True, "devices": [], "summary": {"device_count": 0}, "errors": []}
    with patch.object(system_health_report, "get_device_inventory", return_value=empty):
        yield


@pytest.fixture(autouse=True)
def _no_real_discovery_store():
    """No test may write AI repair ideas to the real logs/repair_discoveries.json.

    Uses the standard library temp folder (not pytest's tmp_path) and a fresh,
    empty store for every test.
    """
    import tempfile
    from pathlib import Path
    from agent import repair_discovery
    with tempfile.TemporaryDirectory(prefix="autoheal_discoveries_") as folder:
        with patch.object(repair_discovery, "DISCOVERY_PATH", Path(folder) / "repair_discoveries.json"):
            yield


@pytest.fixture(autouse=True)
def _no_real_ai_telemetry():
    """No test may append to the real logs/ai_telemetry.jsonl.

    Each test gets its own empty telemetry file in a temp folder.
    """
    import tempfile
    from pathlib import Path
    from agent import ai_engine
    with tempfile.TemporaryDirectory(prefix="autoheal_ai_telemetry_") as folder:
        with patch.object(ai_engine, "TELEMETRY_PATH", Path(folder) / "ai_telemetry.jsonl"):
            yield


@pytest.fixture(autouse=True)
def _no_real_history_context():
    """No test may read the real logs/system_history.json for AI history context.

    Points the reader at a missing file (empty history). Tests that need history
    patch it themselves, which takes precedence.
    """
    import tempfile
    from pathlib import Path
    from agent import history_context
    with tempfile.TemporaryDirectory(prefix="autoheal_history_ctx_") as folder:
        with patch.object(history_context, "HISTORY_PATH", Path(folder) / "system_history.json"):
            yield


@pytest.fixture(autouse=True)
def _no_real_process_samples():
    """No test may read or append to the real logs/process_samples.jsonl."""
    import tempfile
    from pathlib import Path
    from monitoring import process_sampler
    with tempfile.TemporaryDirectory(prefix="autoheal_process_samples_") as folder:
        with patch.object(process_sampler, "SAMPLES_PATH", str(Path(folder) / "process_samples.jsonl")):
            yield


@pytest.fixture(autouse=True)
def _no_real_browser_policy_record():
    """No test may read or write the real logs/browser_policy_changes.json."""
    import tempfile
    from pathlib import Path
    from healing import browser_memory
    with tempfile.TemporaryDirectory(prefix="autoheal_browser_record_") as folder:
        with patch.object(browser_memory, "RECORD_PATH", str(Path(folder) / "browser_policy_changes.json")):
            yield


@pytest.fixture(autouse=True)
def _no_real_app_identity_reads():
    """No test may read real windows, the foreground app or .exe version info.

    The RAM investigation's app details then read as unknown. Tests of
    monitoring.app_identity patch these readers themselves.
    """
    from monitoring import app_identity
    with patch.object(app_identity, "_window_pids", return_value=[]), \
         patch.object(app_identity, "_foreground_pid", return_value=None), \
         patch.object(app_identity, "_file_version_info", return_value={}):
        yield
