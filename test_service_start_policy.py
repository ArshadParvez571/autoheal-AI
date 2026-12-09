"""Phase A: protected-service policy and the AI start eligibility floor.

Pure functions on synthetic records: nothing queries or changes Windows.
"""

from datetime import datetime
from unittest.mock import patch

import pytest

import config
from diagnosis import service_state_classifier as clf
from healing import os_service_healing
from healing import service_start_policy as policy

NOW = datetime(2026, 12, 7, 12, 0, 0)
SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
VENDOR = '"C:\\Program Files\\Vendor\\svc.exe"'


def rec(name="Themes", status="stopped", start_type="automatic", *, trigger=False, path=SVCHOST,
        dependencies=(), dependents=(), display=None, **extra):
    record = {
        "name": name, "display_name": display or name, "status": status, "start_type": start_type,
        "trigger_start": trigger, "delayed_start": False, "binary_path": path,
        "service_type": "Share Process",
        "dependencies": None if dependencies is None else list(dependencies),
        "dependency_groups": [], "dependents": list(dependents), "access_denied": False,
        "win32_exit_code": 0, "last_exit_code_nonzero": False,
    }
    record.update(extra)
    return record


def cls(record, kind=clf.STOPPED_NO_HISTORY):
    return {"name": record.get("name"), "classification": kind, "confidence": "low"}


def floor(record, kind=clf.STOPPED_NO_HISTORY, **kwargs):
    kwargs.setdefault("now", NOW)
    kwargs.setdefault("system_root", "C:\\Windows")
    kwargs.setdefault("inventory_by_name", {"RpcSs": rec("RpcSs", "running")})
    return policy.ai_start_floor(record, cls(record, kind), **kwargs)


# ------------------------------------------------------- protected policy
def test_ordinary_windows_service_is_not_protected():
    assert policy.service_protection(rec("Themes")) == {"protected": False, "reasons": []}


@pytest.mark.parametrize("name", ["RpcSs", "rpcss", "EventLog", "WinDefend", "MpsSvc", "CryptSvc",
                                  "TrustedInstaller", "Dhcp", "Dnscache", "WlanSvc", "TermService",
                                  "WinRM", "gpsvc", "sppsvc", "wuauserv", "BITS", "Winmgmt"])
def test_core_security_servicing_and_network_services_are_protected(name):
    assert policy.service_protection(rec(name))["protected"] is True


def test_per_user_copy_of_a_protected_service_is_protected():
    result = policy.service_protection(rec("webthreatdefusersvc_4243d"))
    assert result["protected"] is True
    assert policy.per_user_template("CDPUserSvc_4243d") == "CDPUserSvc"
    assert policy.per_user_template("Themes") is None


@pytest.mark.parametrize("change, text", [
    ({"service_type": "Kernel Driver"}, "Driver-type"),
    ({"service_type": "File System Driver"}, "Driver-type"),
    ({"start_type": "boot"}, "Boot or system"),
    ({"start_type": "system"}, "Boot or system"),
    ({"binary_path": "C:\\Windows\\system32\\lsass.exe"}, "core Windows program"),
    ({"binary_path": '"C:\\Windows\\system32\\services.exe"'}, "core Windows program"),
    ({"display_name": "Contoso Firewall Helper"}, "firewall"),
    ({"display_name": "Windows Backup Agent"}, "backup"),
    ({"display_name": "Network Thing"}, "network"),
    ({"display_name": "AVG Tools"}, "avg"),
    ({"dependents": ["a", "b", "c"]}, "core hub"),
])
def test_structural_and_role_rules_protect(change, text):
    result = policy.service_protection(rec("Odd", **change))
    assert result["protected"] is True
    assert text in " ".join(result["reasons"])


def test_two_dependents_is_not_a_hub():
    assert policy.service_protection(rec("Odd", dependents=["a", "b"]))["protected"] is False


def test_config_denylist_only_adds_protection():
    with patch.object(config, "SERVICE_START_DENYLIST", ("Themes",)):
        assert policy.service_protection(rec("Themes"))["protected"] is True
    with patch.object(config, "SERVICE_START_DENYLIST", ()):           # emptied config...
        assert policy.service_protection(rec("RpcSs"))["protected"] is True   # ...built-ins still apply


@pytest.mark.parametrize("record", [None, {}, {"name": ""}, {"name": None}, "Themes"])
def test_missing_record_is_treated_as_protected(record):
    assert policy.service_protection(record)["protected"] is True


# ------------------------------------------------------------- the floor
def test_complete_evidence_passes_the_floor():
    result = floor(rec("Themes", dependencies=["RpcSs"]))
    assert result["eligible"] is True and result["blocked_reasons"] == []
    assert "start_windows_service" in result["allowed_ai_decisions"]
    assert floor(rec("Themes"), clf.UNEXPECTEDLY_STOPPED)["eligible"] is True


@pytest.mark.parametrize("change, text", [
    ({"status": "running"}, "not stopped"),
    ({"status": None}, "not stopped"),
    ({"start_type": "manual"}, "not automatic"),
    ({"start_type": "disabled"}, "not automatic"),
    ({"start_type": None}, "not automatic"),
    ({"trigger_start": True}, "Trigger-start"),
    ({"trigger_start": None}, "Trigger-start"),
    ({"access_denied": True}, "Access was denied"),
    ({"binary_path": None}, "program location is unknown"),
    ({"binary_path": VENDOR}, "Third-party"),
    ({"dependencies": None}, "Dependencies could not be read"),
    ({"dependencies": ["Missing"]}, "could not be found"),
    ({"dependency_groups": ["Group"]}, "service group"),
    ({"name": "CDPUserSvc_4243d"}, "Per-user"),
    ({"name": "RpcSs"}, "Protected service"),
])
def test_floor_blocks_missing_evidence_and_unsafe_cases(change, text):
    result = floor(rec(**{"name": "Themes", **change}) if "name" in change else rec(**change))
    assert result["eligible"] is False
    assert text in " ".join(result["blocked_reasons"])
    assert "start_windows_service" not in result["allowed_ai_decisions"]


def test_floor_blocks_a_stopped_dependency():
    inventory = {"RpcSs": rec("RpcSs", "running"), "Base": rec("Base", "stopped")}
    result = floor(rec("Themes", dependencies=["rpcss", "Base"]), inventory_by_name=inventory)
    assert result["eligible"] is False
    assert any("Base is not running" in reason for reason in result["blocked_reasons"])


@pytest.mark.parametrize("kind", [clf.UNKNOWN, clf.INSUFFICIENT_EVIDENCE, clf.RUNNING,
                                  clf.IDLE_DEMAND_OR_TRIGGER, clf.DISABLED_OR_POLICY,
                                  clf.BLOCKED_BY_DEPENDENCY, clf.VENDOR_SELF_STOPPING, None])
def test_only_unexpected_or_no_history_classes_are_considered(kind):
    assert floor(rec("Themes"), kind)["eligible"] is False


def test_classification_must_belong_to_the_same_service():
    record = rec("Themes")
    result = policy.ai_start_floor(record, {"name": "Other", "classification": clf.STOPPED_NO_HISTORY},
                                   inventory_by_name={}, now=NOW, system_root="C:\\Windows")
    assert result["eligible"] is False and "exact service" in " ".join(result["blocked_reasons"])


def test_recent_failed_start_blocks():
    result = floor(rec("Themes"), recent_failed_starts={"themes"})
    assert result["eligible"] is False and "recently failed" in " ".join(result["blocked_reasons"])


@pytest.mark.parametrize("timestamp, blocked", [
    ("2026-12-06T09:00:00", True),     # recent change: may be intentional
    ("not a time", True),              # unknown time: treated as recent
    ("2026-10-01T09:00:00", False),    # old change
])
def test_recent_startup_type_change_blocks(timestamp, blocked):
    event = {"source": "Service Control Manager", "event_id": 7040, "timestamp": timestamp,
             "message": "The start type of the Themes service was changed from auto start to demand start."}
    assert floor(rec("Themes"), events=[event])["eligible"] is (not blocked)


def test_every_failed_check_is_listed():
    result = floor(rec("RpcSs", status="running", start_type="manual", trigger=None, path=None))
    assert len(result["blocked_reasons"]) >= 5


def test_non_dict_inputs_fail_closed():
    assert policy.ai_start_floor(None, None, now=NOW)["eligible"] is False


def test_inputs_are_not_modified():
    record = rec("Themes", dependencies=["RpcSs"])
    before = dict(record)
    floor(record)
    assert record == before


# ---------------------------------------------- Phase A changes no behaviour
def test_built_in_start_list_is_unchanged():
    assert os_service_healing.ALLOWED_SERVICE_NAMES == frozenset(
        {"wuauserv", "BITS", "Audiosrv", "Winmgmt", "W32Time"})
