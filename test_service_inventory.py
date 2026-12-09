"""Mocked tests for the read-only Windows service inventory.

Nothing here queries or changes real Windows services: psutil, the CIM query
and the registry are all replaced by in-memory fakes.
"""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import psutil
import pytest

from healing import os_service_healing
from monitoring import os_services, service_inventory as inv


# ---------------------------------------------------------------- fakes
class FakeService:
    def __init__(self, name, data=None, error=None):
        self._name, self._data, self._error = name, data, error

    def name(self):
        return self._name

    def as_dict(self):
        if self._error is not None:
            raise self._error
        return dict(self._data)

    def __getattr__(self, attr):          # any control call would fail loudly
        raise AssertionError(f"service-control method used: {attr}")


def scm(name, status, start_type, pid=None, display=None, account="LocalSystem", description="desc"):
    return FakeService(name, {"name": name, "display_name": display or name, "status": status,
                              "start_type": start_type, "pid": pid, "username": account,
                              "description": description, "binpath": "x.exe"})


def fake_psutil(services=None, iter_error=None, has_iter=True):
    def iterate():
        if iter_error is not None:
            raise iter_error
        return iter(services or [])
    namespace = SimpleNamespace(AccessDenied=psutil.AccessDenied, NoSuchProcess=psutil.NoSuchProcess)
    if has_iter:
        namespace.win_service_iter = iterate
    return namespace


def cim_row(name, state="Stopped", mode="Manual", exit_code=0, specific=0, delayed=False, **extra):
    row = {"Name": name, "DisplayName": name, "State": state, "StartMode": mode,
           "DelayedAutoStart": delayed, "ExitCode": exit_code, "ServiceSpecificExitCode": specific,
           "ProcessId": 0, "StartName": "LocalSystem", "Description": None}
    row.update(extra)
    return row


class CimRunner:
    def __init__(self, rows=None, returncode=0, stdout=None, stderr="", error=None):
        self.calls = []
        self.rows, self.returncode, self.stdout, self.stderr, self.error = rows, returncode, stdout, stderr, error

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error is not None:
            raise self.error
        stdout = self.stdout if self.stdout is not None else json.dumps(self.rows or [])
        return SimpleNamespace(returncode=self.returncode, stdout=stdout, stderr=self.stderr)


class FakeKey:
    def __init__(self, values, has_trigger):
        self.values, self.has_trigger = values, has_trigger

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeRegistry:
    """``config`` maps service name -> dict(values=..., trigger=bool) or an exception."""
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 0x20019

    def __init__(self, config):
        self.config, self.access_masks = config, []

    def OpenKey(self, parent, sub_key, reserved, access):
        self.access_masks.append(access)
        if isinstance(parent, FakeKey):
            if sub_key == "TriggerInfo" and parent.has_trigger:
                return FakeKey({}, False)
            raise FileNotFoundError(sub_key)
        name = sub_key.rsplit("\\", 1)[-1]
        entry = self.config.get(name)
        if entry is None:
            raise FileNotFoundError(sub_key)
        if isinstance(entry, Exception):
            raise entry
        return FakeKey(entry.get("values", {}), entry.get("trigger", False))

    def QueryValueEx(self, key, value_name):
        if value_name not in key.values:
            raise FileNotFoundError(value_name)
        return key.values[value_name], 7

    def __getattr__(self, attr):          # SetValueEx, CreateKey, DeleteKey... never allowed
        raise AssertionError(f"registry write method used: {attr}")


def run_inventory(services, cim=None, registry=None, include_registry=True, **psutil_kwargs):
    runner = cim if cim is not None else CimRunner([])
    with patch.object(inv, "psutil", fake_psutil(services, **psutil_kwargs)), \
            patch.object(inv.platform, "system", return_value="Windows"):
        result = inv.get_windows_service_inventory(
            cim_runner=runner, registry=registry if registry is not None else FakeRegistry({}),
            include_registry=include_registry)
    return result, runner


def by_name(result):
    return {item["name"]: item for item in result["services"]}


# ------------------------------------------------------------ a mixed PC
SERVICES = [
    scm("WSearch", "running", "automatic", pid=4321, display="Windows Search"),
    scm("MapsBroker", "stopped", "automatic", display="Downloaded Maps Manager"),
    scm("Spooler", "stopped", "manual", display="Print Spooler"),
    scm("RemoteRegistry", "stopped", "disabled", display="Remote Registry"),
    scm("RPCSS", "running", "automatic", pid=900, account="NT AUTHORITY\\NetworkService"),
    scm("Audiosrv", "running", "automatic", pid=2000),
]
CIM_ROWS = [
    cim_row("WSearch", "Running", "Auto", delayed=True),
    cim_row("MapsBroker", "Stopped", "Auto", exit_code=50, delayed=True),
    cim_row("Spooler", "Stopped", "Manual", exit_code=1077),
    cim_row("RemoteRegistry", "Stopped", "Disabled", exit_code=1077),
    cim_row("RPCSS", "Running", "Auto"),
    cim_row("Audiosrv", "Running", "Auto"),
]
REGISTRY = {
    "WSearch": {"values": {"DependOnService": ["RPCSS"], "DelayedAutostart": 1}},
    "MapsBroker": {"values": {"DependOnService": ["RPCSS"], "DelayedAutostart": 1}, "trigger": True},
    "Spooler": {"values": {"DependOnService": ["RPCSS", "http"]}, "trigger": True},
    "RemoteRegistry": {"values": {"DependOnService": ["RPCSS"]}},
    "RPCSS": {"values": {"DependOnGroup": ["Group A"]}},
    "Audiosrv": {"values": {"DependOnService": ["AudioEndpointBuilder", "RPCSS"]}},
}


@pytest.fixture
def mixed():
    result, runner = run_inventory(SERVICES, CimRunner(CIM_ROWS), FakeRegistry(REGISTRY))
    return result, by_name(result), runner


# ---------------------------------------------------------------- tests
def test_every_service_is_discovered_with_status_and_start_type(mixed):
    result, services, _ = mixed
    assert set(services) == {"WSearch", "MapsBroker", "Spooler", "RemoteRegistry", "RPCSS", "Audiosrv"}
    assert result["read_only"] is True and result["errors"] == []
    assert result["sources"] == {"service_control_manager": "ok", "cim": "ok", "registry": "ok"}
    assert services["WSearch"]["status"] == "running" and services["WSearch"]["pid"] == 4321
    assert services["MapsBroker"]["status"] == "stopped" and services["MapsBroker"]["pid"] is None
    assert services["Spooler"]["start_type"] == "manual"
    assert services["RemoteRegistry"]["start_type"] == "disabled"
    assert services["RPCSS"]["service_account"] == "NT AUTHORITY\\NetworkService"
    assert services["WSearch"]["display_name"] == "Windows Search"
    assert services["WSearch"]["description"] == "desc"
    assert [item["name"] for item in result["services"]] == sorted(services, key=str.casefold)


def test_delayed_and_trigger_start_are_reported(mixed):
    _, services, _ = mixed
    assert services["WSearch"]["delayed_start"] is True
    assert services["WSearch"]["start_type_detail"] == "delayed automatic"
    assert services["MapsBroker"]["start_type_detail"] == "delayed automatic (trigger start)"
    assert services["Spooler"]["start_type_detail"] == "manual (trigger start)"
    assert services["RPCSS"]["delayed_start"] is False and services["RPCSS"]["trigger_start"] is False


def test_dependencies_and_dependents(mixed):
    _, services, _ = mixed
    assert services["Spooler"]["dependencies"] == ["RPCSS", "http"]
    assert services["RPCSS"]["dependency_groups"] == ["Group A"]
    assert services["RPCSS"]["dependents"] == ["Audiosrv", "MapsBroker", "RemoteRegistry", "Spooler", "WSearch"]
    # A dependency that is not installed is kept but creates no record.
    assert "http" not in services and "AudioEndpointBuilder" not in services


def test_exit_codes_are_described_only_for_stopped_services(mixed):
    _, services, _ = mixed
    assert services["MapsBroker"]["win32_exit_code"] == 50
    assert services["MapsBroker"]["last_exit_code_nonzero"] is True
    assert "not supported" in services["MapsBroker"]["exit_code_meaning"]
    assert services["Spooler"]["last_exit_code_nonzero"] is False        # 1077 = never started
    assert "has not been started" in services["Spooler"]["exit_code_meaning"]
    assert services["WSearch"]["last_exit_code_nonzero"] is None         # running: not judged


def test_service_specific_and_unknown_exit_codes():
    rows = [cim_row("A", exit_code=1066, specific=3), cim_row("B", exit_code=12345)]
    result, _ = run_inventory([scm("A", "stopped", "manual"), scm("B", "stopped", "manual")], CimRunner(rows))
    services = by_name(result)
    assert services["A"]["exit_code_meaning"].endswith("(service code 3)")
    assert services["A"]["service_specific_exit_code"] == 3
    assert services["B"]["exit_code_meaning"] == "Windows error code 12345."
    assert result["summary"]["stopped_with_nonzero_exit_code"] == 2


def test_summary_counts(mixed):
    summary = mixed[0]["summary"]
    assert summary["total"] == 6 and summary["running"] == 3 and summary["stopped"] == 3
    assert summary["automatic"] == 4 and summary["delayed_automatic"] == 2
    assert summary["manual"] == 1 and summary["disabled"] == 1 and summary["trigger_start"] == 2
    assert summary["stopped_automatic"] == 1 and summary["stopped_with_nonzero_exit_code"] == 1
    assert summary["access_denied"] == 0 and summary["other_or_unknown_status"] == 0


def test_monitored_flag_marks_only_the_existing_12_services(mixed):
    _, services, _ = mixed
    monitored = {name for name, item in services.items() if item["monitored_by_autoheal"]}
    expected = {name for name in services if name.casefold() in {s[0].casefold() for s in os_services.WINDOWS_SERVICES}}
    assert monitored == expected and "Audiosrv" in monitored and "MapsBroker" not in monitored


def test_access_denied_service_is_kept_and_filled_from_cim():
    services = [FakeService("Locked", error=psutil.AccessDenied()), scm("Open", "running", "manual")]
    result, _ = run_inventory(services, CimRunner([cim_row("Locked", "Running", "Auto")]))
    locked = by_name(result)["Locked"]
    assert locked["access_denied"] is True
    assert any("Permission denied" in error for error in locked["errors"])
    assert locked["status"] == "running" and locked["start_type"] == "automatic"
    assert result["summary"]["access_denied"] == 1


def test_access_denied_without_other_sources_leaves_unknowns_as_none():
    result, _ = run_inventory([FakeService("Locked", error=psutil.AccessDenied())],
                              CimRunner(returncode=1, stderr="Access is denied."))
    locked = by_name(result)["Locked"]
    assert locked["status"] is None and locked["start_type"] is None and locked["pid"] is None
    assert result["summary"]["other_or_unknown_status"] == 1
    assert result["sources"]["cim"] == "failed"


def test_service_that_vanishes_while_being_read():
    result, _ = run_inventory([FakeService("Gone", error=psutil.NoSuchProcess(0))])
    assert any("disappeared" in error for error in by_name(result)["Gone"]["errors"])


def test_missing_registry_key_and_values():
    registry = FakeRegistry({"NoValues": {"values": {}}})
    result, _ = run_inventory([scm("NoValues", "stopped", "manual"), scm("NoKey", "stopped", "manual")],
                              registry=registry)
    services = by_name(result)
    assert services["NoValues"]["dependencies"] == [] and services["NoValues"]["delayed_start"] is False
    assert services["NoValues"]["errors"] == []
    assert services["NoKey"]["dependencies"] is None and services["NoKey"]["trigger_start"] is None
    assert any("no registry configuration key" in error for error in services["NoKey"]["errors"])


@pytest.mark.parametrize("error, text", [(PermissionError(), "Permission denied"), (OSError(), "OSError")])
def test_registry_access_errors_are_recorded_not_raised(error, text):
    result, _ = run_inventory([scm("Svc", "running", "automatic")], registry=FakeRegistry({"Svc": error}))
    record = by_name(result)["Svc"]
    assert record["dependencies"] is None and record["status"] == "running"
    assert any(text in item for item in record["errors"])


def test_unsafe_names_are_not_used_as_registry_paths():
    registry = FakeRegistry({})
    result, _ = run_inventory([scm("bad\\..\\name", "running", "manual")], registry=registry)
    assert registry.access_masks == []
    assert any("not usable" in error for error in result["services"][0]["errors"])


@pytest.mark.parametrize("runner, text", [
    (CimRunner(error=subprocess.TimeoutExpired("powershell.exe", 30)), "timed out"),
    (CimRunner(error=OSError("missing")), "Could not run"),
    (CimRunner(returncode=1, stderr="boom"), "boom"),
    (CimRunner(stdout="not json"), "unreadable"),
    (CimRunner(stdout="42"), "unexpected format"),
])
def test_cim_failures_keep_the_scm_inventory(runner, text):
    result, _ = run_inventory([scm("Svc", "stopped", "manual")], runner)
    assert result["sources"]["cim"] == "failed"
    assert any(text in error for error in result["errors"])
    record = by_name(result)["Svc"]
    assert record["status"] == "stopped" and record["win32_exit_code"] is None
    assert record["last_exit_code_nonzero"] is None


def test_single_cim_object_is_accepted():
    result, _ = run_inventory([], CimRunner(stdout=json.dumps(cim_row("Only", "Running", "Auto"))))
    assert by_name(result)["Only"]["status"] == "running"


@pytest.mark.parametrize("kwargs, status", [({"has_iter": False}, "unavailable"),
                                           ({"iter_error": RuntimeError("scm down")}, "failed")])
def test_cim_is_a_discovery_fallback_when_psutil_cannot_list(kwargs, status):
    result, _ = run_inventory([], CimRunner(CIM_ROWS), FakeRegistry(REGISTRY), **kwargs)
    assert result["sources"]["service_control_manager"] == status
    assert result["summary"]["total"] == 6
    services = by_name(result)
    assert services["RemoteRegistry"]["start_type"] == "disabled"
    assert services["WSearch"]["start_type_detail"] == "delayed automatic"


def test_service_missing_from_psutil_is_added_from_cim():
    result, _ = run_inventory([scm("A", "running", "manual")],
                              CimRunner([cim_row("A", "Running"), cim_row("Hidden", "Stopped", "Disabled")]))
    assert set(by_name(result)) == {"A", "Hidden"}


def test_registry_skipped_or_unavailable():
    result, _ = run_inventory([scm("Svc", "running", "manual")], include_registry=False)
    assert result["sources"]["registry"] == "skipped" and by_name(result)["Svc"]["dependencies"] is None
    with patch.dict("sys.modules", {"winreg": None}), \
            patch.object(inv, "psutil", fake_psutil([scm("Svc", "running", "manual")])), \
            patch.object(inv.platform, "system", return_value="Windows"):
        result = inv.get_windows_service_inventory(cim_runner=CimRunner([]))
    assert result["sources"]["registry"] == "unavailable"


def test_non_windows_platform_returns_an_empty_error_result():
    runner = CimRunner([])
    with patch.object(inv.platform, "system", return_value="Linux"):
        result = inv.get_windows_service_inventory(cim_runner=runner, registry=FakeRegistry({}))
    assert result["services"] == [] and result["summary"]["total"] == 0
    assert "only on Windows" in result["errors"][0] and runner.calls == []


def test_inventory_is_read_only(mixed):
    _, _, runner = mixed
    # Exactly one fixed CIM query, as an argument list, never a shell string.
    assert len(runner.calls) == 1
    args, kwargs = runner.calls[0]
    assert args == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", inv._CIM_SCRIPT]
    assert kwargs.get("shell") in (None, False) and kwargs["timeout"] == inv.CIM_TIMEOUT_SECONDS
    lowered = inv._CIM_SCRIPT.casefold()
    for verb in ("start-service", "stop-service", "set-service", "restart-service",
                 "invoke-cimmethod", "sc.exe", "set-itemproperty", "remove-"):
        assert verb not in lowered
    # The registry is opened with KEY_READ only (FakeRegistry fails on any write call).
    registry = FakeRegistry(REGISTRY)
    run_inventory(SERVICES, CimRunner(CIM_ROWS), registry)
    assert registry.access_masks and set(registry.access_masks) == {FakeRegistry.KEY_READ}


def test_existing_monitor_and_allowlist_are_unchanged(mixed):
    assert len(os_services.WINDOWS_SERVICES) == 12
    assert os_service_healing.ALLOWED_SERVICE_NAMES == frozenset(
        {"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})


def test_program_path_and_service_type_are_collected():
    rows = [cim_row("Svc", "Running", "Auto", PathName="C:\\cim.exe", ServiceType="Share Process"),
            cim_row("CimOnly", PathName="C:\\Windows\\only.exe", ServiceType="Own Process")]
    result, _ = run_inventory([scm("Svc", "running", "automatic")], CimRunner(rows))
    services = by_name(result)
    assert services["Svc"]["binary_path"] == "x.exe"          # psutil value wins
    assert services["Svc"]["service_type"] == "Share Process"
    assert services["CimOnly"]["binary_path"] == "C:\\Windows\\only.exe"
    assert "PathName, ServiceType" in inv._CIM_SCRIPT
