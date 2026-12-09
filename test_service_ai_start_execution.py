"""Phase D: approval, execution, live re-checks, stability, failure memory and
outcome for AI-evaluated service starts.

Everything is mocked: no Windows query, no sc.exe, no real service is started.
"""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import config
from agent import agent_controller
from dashboard import approval_dispatch, os_repairs
from diagnosis import service_state_classifier as clf
from healing import os_recovery_cooldown, os_service_healing as svc, service_start_memory as memory

SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
NOW = 1_800_000_000.0


def rec(name, status="stopped", start_type="automatic", *, trigger=False, exit_code=0,
        dependencies=(), **extra):
    record = {
        "name": name, "display_name": name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": trigger, "delayed_start": False,
        "win32_exit_code": exit_code, "service_specific_exit_code": 0, "exit_code_meaning": "meaning.",
        "binary_path": SVCHOST, "service_type": "Share Process", "dependencies": list(dependencies),
        "dependency_groups": [], "dependents": [], "service_account": "LocalSystem",
        "last_exit_code_nonzero": (exit_code not in (0, 1077)) if status == "stopped" else None,
        "monitored_by_autoheal": False, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


def inventory(*records):
    return {"read_only": True, "services": list(records), "errors": []}


LIVE_OK = inventory(rec("RpcSs", "running"), rec("Themes", dependencies=["RpcSs"]))


@pytest.fixture(autouse=True)
def clean_state():
    os_recovery_cooldown.clear()
    os_repairs.clear_service_running_history()
    with patch.object(config, "SERVICE_START_EXTRA_ALLOWLIST", ()):
        yield
    os_recovery_cooldown.clear()


# ------------------------------------------------------------ failure memory
def test_failure_memory_records_and_expires(tmp_path_factory):
    path = tmp_path_factory.mktemp("memory") / "failures.json"
    assert memory.record_start_failure("Themes", "did not stay running", now=NOW, path=path)
    assert memory.recent_start_failures(now=NOW + 3600, path=path) == {"themes"}
    assert memory.start_failure_details("THEMES", now=NOW + 60, path=path)["reason"] == "did not stay running"
    assert memory.recent_start_failures(now=NOW + 25 * 3600, path=path) == set()     # 24 h window


def test_failure_memory_handles_bad_files_and_names(tmp_path_factory):
    folder = tmp_path_factory.mktemp("memory")
    broken = folder / "broken.json"
    broken.write_text("not json", encoding="utf-8")
    assert memory.recent_start_failures(path=broken) == set()
    broken.write_text(json.dumps({"themes": {"failed_at": "soon"}}), encoding="utf-8")
    assert memory.recent_start_failures(path=broken) == set()
    assert memory.record_start_failure("", "x", path=folder / "a.json") is False
    assert memory.record_start_failure(None, "x", path=folder / "a.json") is False


def test_failure_memory_window_comes_from_config(tmp_path_factory):
    path = tmp_path_factory.mktemp("memory") / "failures.json"
    memory.record_start_failure("Themes", "x", now=NOW, path=path)
    with patch.object(config, "SERVICE_START_FAILURE_MEMORY_HOURS", 2):
        assert memory.recent_start_failures(now=NOW + 3 * 3600, path=path) == set()


# ------------------------------------------------------- live policy re-check
def test_live_check_passes_for_an_eligible_service():
    result = svc.live_ai_start_check("Themes", inventory_reader=lambda: LIVE_OK)
    assert result["eligible"] is True, result["blocked_reasons"]


@pytest.mark.parametrize("live, text", [
    (inventory(rec("RpcSs", "running")), "not found"),
    (inventory(rec("RpcSs", "stopped"), rec("Themes", dependencies=["RpcSs"])), "RpcSs is not running"),
    (inventory(rec("RpcSs", "running"), rec("Themes", trigger=True)), "Trigger-start"),
    (inventory(rec("RpcSs", "running"), rec("Themes", start_type="manual")), "not automatic"),
    (inventory(rec("RpcSs", "running"), rec("Themes", "running")), "not stopped"),
    (inventory(rec("RpcSs", "running"), rec("Themes", display_name="Theme Firewall")), "Protected service"),
])
def test_live_check_blocks_from_fresh_data(live, text):
    result = svc.live_ai_start_check("Themes", inventory_reader=lambda: live)
    assert result["eligible"] is False and text in " ".join(result["blocked_reasons"])


def test_live_check_fails_closed_when_the_inventory_cannot_be_read():
    def broken():
        raise OSError("no access")
    result = svc.live_ai_start_check("Themes", inventory_reader=broken)
    assert result["eligible"] is False and "Could not read" in result["blocked_reasons"][0]


def test_live_check_respects_failure_memory():
    memory.record_start_failure("Themes", "did not stay running")
    result = svc.live_ai_start_check("Themes", inventory_reader=lambda: LIVE_OK)
    assert result["eligible"] is False and "recently failed" in " ".join(result["blocked_reasons"])


# ----------------------------------------------------------------- executor
class FakeService:
    def __init__(self, states):
        self.states = list(states)

    def __call__(self, name):
        status, start_type = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return SimpleNamespace(as_dict=lambda: {"status": status, "start_type": start_type})


def start(name="Themes", states=(("stopped", "automatic"),) * 2 + (("running", "automatic"),) * 2, *,
          live=LIVE_OK, approved=True, returncode=0, admin=True):
    approval = {**svc.build_service_approval(name), "approved": approved}
    calls, reads = [], []

    def reader():
        reads.append(1)
        return live

    result = svc.start_approved_service(
        name, approval, is_administrator=lambda: admin, service_get=FakeService(states),
        command_runner=lambda *args, **kwargs: calls.append(args[0]) or SimpleNamespace(
            returncode=returncode, stdout="", stderr="boom"),
        clock=lambda: 0.0, sleeper=lambda seconds: None, stability_seconds=30, inventory_reader=reader)
    return result, calls, reads


def test_ai_evaluated_start_runs_only_the_fixed_command_and_must_stay_running():
    result, calls, reads = start()
    assert result["status"] == "completed" and result["verification_outcome"] == "verified"
    assert result["allowlist_source"] == "ai_evaluated_policy"
    assert result["live_policy_check"] == {"eligible": True, "blocked_reasons": []}
    assert result["stability_check"] == "passed" and result["stability_check_seconds"] == 30
    assert calls == [["sc.exe", "start", "Themes"]] and reads == [1]


def test_unapproved_ai_start_waits_without_reading_or_running_anything():
    result, calls, reads = start(approved=False)
    assert result["status"] == "awaiting_approval" and calls == [] and reads == []


def test_no_admin_blocks_before_the_live_check():
    result, calls, reads = start(admin=False)
    assert result["status"] == "blocked" and calls == [] and reads == []


@pytest.mark.parametrize("live", [
    inventory(),                                                              # not found
    inventory(rec("RpcSs", "stopped"), rec("Themes", dependencies=["RpcSs"])),  # dependency down
    inventory(rec("RpcSs", "running"), rec("Themes", dependents=["a", "b", "c"])),  # hub
])
def test_live_check_blocks_the_start(live):
    result, calls, _ = start(live=live)
    assert result["status"] == "blocked" and calls == []
    assert result["execution_attempted"] is False
    assert "Live safety re-check" in result["reason"]


@pytest.mark.parametrize("name", ["RpcSs", "EventLog", "WinDefend"])
def test_protected_services_are_blocked_even_when_approved(name):
    live = inventory(rec(name))
    result, calls, _ = start(name, live=live)
    assert result["status"] == "blocked" and calls == []


def test_config_denylist_blocks_before_anything_else():
    with patch.object(config, "SERVICE_START_DENYLIST", ("Themes",)):
        result, calls, reads = start()
    assert result["status"] == "blocked" and calls == [] and reads == []


def test_service_that_stops_again_fails_and_is_remembered():
    states = [("stopped", "automatic"), ("stopped", "automatic"), ("running", "automatic"),
              ("stopped", "automatic")]
    result, _, _ = start(states=states)
    assert result["status"] == "verification_failed" and result["stability_check"] == "failed"
    assert "themes" in memory.recent_start_failures()
    # The next attempt is blocked by the memory (manual review).
    again, calls, _ = start()
    assert again["status"] == "blocked" and calls == []


def test_failed_start_command_is_remembered():
    result, _, _ = start(returncode=1)
    assert result["status"] == "start_failed"
    assert "themes" in memory.recent_start_failures()


def test_manual_start_type_at_execution_is_blocked():
    result, calls, _ = start(states=[("stopped", "manual")])
    assert result["status"] == "blocked" and calls == []


def test_built_in_service_path_is_unchanged_and_never_remembered():
    states = [("stopped", "manual"), ("stopped", "manual"), ("running", "manual")]
    result, calls, reads = start("BITS", states=states, returncode=0)
    assert result["status"] == "completed" and result["allowlist_source"] == "built_in"
    assert "stability_check" not in result and reads == []
    failed, _, _ = start("BITS", states=[("stopped", "manual")], returncode=1)
    assert failed["status"] == "start_failed" and memory.recent_start_failures() == set()


# --------------------------------------------------------------- dispatcher
def test_dispatcher_only_accepts_a_gated_start_after_ai_validation():
    decision = {"selected_action": "start_windows_service", "target_process": "Themes",
                "target_pid": None, "target_device": None, "parameters": {},
                "requires_ai_decision": True}
    approval = {**svc.build_service_approval("Themes"), "approved": True}
    with patch("healing.auto_repair.execute_auto_repair", return_value={"status": "completed"}) as execute, \
            patch("healing.safety_gate._is_admin", return_value=True):
        blocked = approval_dispatch.dispatch_approved_repair(decision, {}, approval, "OS")
        assert blocked["status"] == "blocked"
        execute.assert_not_called()
        allowed = approval_dispatch.dispatch_approved_repair(
            {**decision, "ai_evaluated_service_start": True}, {}, approval, "OS")
    assert allowed["status"] == "completed"
    execute.assert_called_once()
    assert execute.call_args.kwargs["target_process"] == "Themes"


# ------------------------------------------------------------- scan + verify
def _scan(services, events=()):
    return os_repairs.collect_os_repair_scan(report={
        "services": {"services": []}, "event_logs": {"events": list(events)},
        "service_inventory": inventory(*services)})


def test_failure_memory_removes_the_gated_candidate_from_the_scan():
    memory.record_start_failure("Themes", "did not stay running")
    scan = _scan([rec("RpcSs", "running"), rec("Themes", dependencies=["RpcSs"])])
    assert scan["ai_gated_candidates"] == []
    finding = next(item for item in scan["issues"] if item.get("target") == "Themes")
    assert "recently failed" in " ".join(finding["start_policy"]["blocked_reasons"])


def test_verification_reads_services_from_the_inventory():
    finding = {"category": clf.INVENTORY_FINDING_CATEGORY, "target": "Themes"}
    running = {"report": {"services": {"services": []}, "service_inventory": inventory(rec("Themes", "running"))}}
    stopped = {"report": {"services": {"services": []}, "service_inventory": inventory(rec("Themes"))}}
    verdict, evidence = os_repairs._os_verification({"execution_attempted": True}, running, finding,
                                                    "start_windows_service")
    assert verdict == "verified" and evidence["service"]["name"] == "Themes"
    verdict, _ = os_repairs._os_verification({"execution_attempted": True}, stopped, finding,
                                             "start_windows_service")
    assert verdict == "failed"
    assert os_repairs._os_issue_is_resolved(finding, "start_windows_service", running, []) is True
    assert os_repairs._os_issue_is_resolved(finding, "start_windows_service", stopped, []) is False


# -------------------------------------------------- end-to-end staged path
def _ai_decision(finding, candidate, index):
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
            for field in ("name", "status", "start_type", "trigger_start")]
    refs.append({"tool": "investigate_service_inventory", "path": f"/services/{index}/dependency_states"})
    return {
        "issue_id": agent_controller._os_finding_id(finding), "diagnosis": "Themes is stopped.",
        "supporting_evidence": refs, "possible_causes": [], "unknowns": [], "repair_required": True,
        "selected_action": "start_windows_service", "candidate_id": candidate["proposal_id"],
        "target": {"service_name": "Themes"}, "parameters": {}, "reason": "Not core; should run.",
        "confidence": "medium", "manual_review": {"required": False, "recommendation": ""},
        "service_evaluation": {
            "purpose": "Themes.", "role": "User experience.", "core_or_security_critical": False,
            "expected_state": "running", "trigger_start_assessment": "Not trigger-started.",
            "dependency_assessment": "RpcSs running.", "failure_evidence_assessment": "None.",
            "recommendation": "start"}}


def test_approved_ai_start_goes_through_fresh_validation_then_the_dispatcher():
    services = [rec("RpcSs", "running"), rec("Themes", dependencies=["RpcSs"])]
    scan = _scan(services)
    finding = next(item for item in scan["issues"] if item.get("target") == "Themes")
    candidate = scan["ai_gated_candidates"][0]

    def evidence(scan_value, finding_value, proposal_value):
        result = agent_controller.execute_investigation("investigate_service_inventory", {},
                                                        scan_value["report"])
        return [{"tool": "investigate_service_inventory", "result": result}]

    investigations = evidence(scan, finding, candidate)
    index = next(i for i, row in enumerate(investigations[0]["result"]["result"]["services"])
                 if row["service"]["name"] == "Themes")
    dispatched = {}

    def dispatcher(decision, system_data, approval, subsystem):
        dispatched.update(decision=decision, approval=approval)
        return {"status": "completed", "execution_attempted": True, "verification_outcome": "verified"}

    # Scans are built only when the executor asks: an early "running" scan would add
    # Themes to the seen-running history and change the fresh finding.
    scans = iter([lambda: _scan(services),
                  lambda: _scan([rec("RpcSs", "running"), rec("Themes", "running", dependencies=["RpcSs"])])])
    with patch("healing.os_service_healing._is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, _ai_decision(finding, candidate, index), investigations,
            agent_controller._os_finding_id(finding), candidate["proposal_id"])
        assert prepared["status"] == "ready"
        pending = {}
        staged = os_repairs.stage_os_ai_approval(pending, prepared, token="tok")
        assert staged["status"] == "staged"
        result = os_repairs.execute_staged_os_ai_repair(
            pending, prepared["binding"]["binding_id"], "tok",
            scan_collector=lambda: next(scans)(), evidence_collector=evidence, dispatcher=dispatcher)
    assert result["status"] == "completed_and_verified", result
    assert dispatched["decision"]["ai_evaluated_service_start"] is True
    assert dispatched["decision"]["target_process"] == "Themes"
    assert dispatched["approval"]["approved"] is True
    assert result["verification_evidence"]["service"]["status"] == "running"


def test_staged_ai_start_is_refused_when_fresh_evidence_changed():
    services = [rec("RpcSs", "running"), rec("Themes", dependencies=["RpcSs"])]
    scan = _scan(services)
    finding = next(item for item in scan["issues"] if item.get("target") == "Themes")
    candidate = scan["ai_gated_candidates"][0]

    def evidence(scan_value, finding_value, proposal_value):
        return [{"tool": "investigate_service_inventory", "result": agent_controller.execute_investigation(
            "investigate_service_inventory", {}, scan_value["report"])}]

    investigations = evidence(scan, finding, candidate)
    with patch("healing.os_service_healing._is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, _ai_decision(finding, candidate, 0 if investigations[0]["result"]["result"]["services"][0]
                               ["service"]["name"] == "Themes" else 1), investigations,
            agent_controller._os_finding_id(finding), candidate["proposal_id"])
        pending = {}
        os_repairs.stage_os_ai_approval(pending, prepared, token="tok")
        memory.record_start_failure("Themes", "failed meanwhile")       # candidate disappears
        with patch.object(approval_dispatch, "dispatch_approved_repair") as dispatch:
            result = os_repairs.execute_staged_os_ai_repair(
                pending, prepared["binding"]["binding_id"], "tok",
                scan_collector=lambda: _scan(services), evidence_collector=evidence)
    assert result["status"] == "blocked_before_execution"
    assert result["execution_attempted"] is False
    dispatch.assert_not_called()
