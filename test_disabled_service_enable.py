"""AI-gated "Enable Service" for disabled Windows services (Disabled -> Manual).

Synthetic reports, a mocked AI and mocked service calls only: nothing queries
Windows, runs sc.exe or changes a service.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import config
from agent import agent_controller
from dashboard import approval_dispatch, os_repairs
from diagnosis import service_state_classifier as clf
from healing import os_command, os_recovery_cooldown, os_service_config_healing as svc
from healing.repair_approval import build_approval_request

ACTION = "restore_service_startup_type"
SVCHOST = "C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p"
SSH_PATH = "C:\\WINDOWS\\System32\\OpenSSH\\ssh-agent.exe"


def rec(name, status="stopped", start_type="disabled", *, display=None, path=SVCHOST,
        service_type="Share Process", monitored=False, **extra):
    record = {
        "name": name, "display_name": display or name, "status": status, "start_type": start_type,
        "start_type_detail": start_type, "trigger_start": False, "delayed_start": False,
        "win32_exit_code": 1077, "service_specific_exit_code": 0, "exit_code_meaning": "Never started.",
        "binary_path": path, "service_type": service_type, "dependencies": [], "dependency_groups": [],
        "dependents": [], "service_account": "LocalSystem", "last_exit_code_nonzero": False,
        "monitored_by_autoheal": monitored, "access_denied": False, "errors": [],
    }
    record.update(extra)
    return record


SSH = rec("ssh-agent", display="OpenSSH Authentication Agent", path=SSH_PATH, service_type="Own Process")
PC = [
    rec("RpcSs", "running", "automatic"),
    SSH,
    rec("tzautoupdate", display="Auto Time Zone Updater"),
    rec("RemoteRegistry", display="Remote Registry"),                 # protected (denylist / core)
    rec("shpamsvc", display="Shared PC Account Manager"),             # explicitly protected
    rec("VaultSvc", display="Credential Manager"),                    # in SERVICE_START_DENYLIST
    rec("Spooler", "stopped", "manual"),                              # not disabled: no finding
]


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    os_recovery_cooldown.clear()
    os_repairs.clear_service_running_history()
    monkeypatch.setattr(os_command, "run_fixed", lambda *a, **k: pytest.fail("real command attempted"))
    monkeypatch.setattr(config, "SERVICE_START_EXTRA_ALLOWLIST", ())
    monkeypatch.setattr(config, "SERVICE_STARTUP_ENABLE_OVERRIDES", ("ssh-agent",))
    monkeypatch.setattr(config, "OS_ALLOW_SERVICE_STARTUP_RESTORE", True)
    monkeypatch.setattr(config, "TEST_MODE", False)
    yield
    os_recovery_cooldown.clear()


def scan_of(services=PC):
    return os_repairs.collect_os_repair_scan(report={
        "services": {"services": []}, "event_logs": {"events": []},
        "service_inventory": {"read_only": True, "services": list(services), "errors": []}})


def finding(scan, name):
    return next(item for item in scan["issues"]
                if item["category"] == clf.INVENTORY_FINDING_CATEGORY and item["target"] == name)


def gated(scan):
    """The manual Enable Service (Manual) proposals by service name (also the AI's candidate)."""
    return {item["target_process"]: item for item in scan["proposals"] if item["selected_action"] == ACTION}


# ------------------------------------------------------------------ detection
def test_every_disabled_service_is_listed_with_its_enable_policy():
    scan = scan_of()
    for name in ("ssh-agent", "tzautoupdate", "RemoteRegistry", "shpamsvc", "VaultSvc"):
        item = finding(scan, name)
        assert item["status"] == "Disabled"
        assert item["startup_enable"]["target_start_type"] == "manual"
        assert item["service_record"]["name"] == name
    names = {item["target"] for item in scan["issues"] if item["category"] == clf.INVENTORY_FINDING_CATEGORY}
    assert "Spooler" not in names and "RpcSs" not in names


def test_ssh_agent_is_eligible_through_the_override_only():
    assert finding(scan_of(), "ssh-agent")["startup_enable"]["eligible_for_ai"] is True
    with patch.object(config, "SERVICE_STARTUP_ENABLE_OVERRIDES", ()):
        item = finding(scan_of(), "ssh-agent")
    assert item["startup_enable"]["eligible_for_ai"] is False       # "Authentication" protects it
    assert item["manual_reason"].startswith("Enable Service is blocked")


@pytest.mark.parametrize("name", ["RemoteRegistry", "shpamsvc", "VaultSvc"])
def test_protected_disabled_services_are_blocked(name):
    item = finding(scan_of(), name)
    assert item["startup_enable"]["eligible_for_ai"] is False
    assert item["startup_enable"]["blocked_reasons"]
    assert item.get("decision_state") != "needs_ai_evaluation"


def test_override_never_unlocks_core_or_denylisted_services():
    with patch.object(config, "SERVICE_STARTUP_ENABLE_OVERRIDES", ("VaultSvc", "RemoteRegistry", "shpamsvc")):
        scan = scan_of()
    for name in ("VaultSvc", "RemoteRegistry", "shpamsvc"):
        assert finding(scan, name)["startup_enable"]["eligible_for_ai"] is False
    assert not {"VaultSvc", "RemoteRegistry", "shpamsvc"} & set(gated(scan))


def test_monitored_service_is_not_an_inventory_finding():
    scan = scan_of([rec("RpcSs", "running", "automatic"), rec("tzautoupdate", monitored=True)])
    assert "tzautoupdate" not in gated(scan)


@pytest.mark.parametrize("record, text", [
    ({"name": "x y", "start_type": "disabled"}, "not a valid"),
    ({"name": "tzautoupdate", "start_type": "manual"}, "not disabled"),
    ({"name": "wuauserv", "start_type": "disabled"}, "built-in"),
    ({"name": "shpamsvc", "start_type": "disabled"}, "delete user accounts"),
    (None, "No usable"),
])
def test_enable_problems_fail_closed(record, text):
    assert text in " ".join(svc.disabled_service_enable_problems(record))


# ------------------------------------------------------- AI-gated candidates
def test_manual_button_is_a_proposal_for_eligible_services_only():
    scan = scan_of()
    assert set(gated(scan)) == {"ssh-agent", "tzautoupdate"}
    assert not any(item["selected_action"] == ACTION for item in scan["ai_gated_candidates"])
    for name, proposal in gated(scan).items():
        assert proposal.get("requires_ai_decision") is not True          # never waits for the AI
        assert proposal["decision_source"] == "deterministic_rule"
        assert proposal["finding_category"] == clf.INVENTORY_FINDING_CATEGORY
        assert proposal["approval_request"].get("approved") is not True  # you still approve
        assert proposal["proposal_id"] == build_approval_request(ACTION, target_process=name)["approval_id"]
        assert "Disabled to Manual" in proposal["reason"] and "not started" in proposal["reason"]
    register = {item["affected_component"]: item["finding_bucket"]
                for item in os_repairs.build_unified_issue_register(scan)}
    assert register["ssh-agent"] == "repairable_active"


def test_cooldown_blocks_the_candidate():
    os_recovery_cooldown.record(ACTION, "ssh-agent")
    scan = scan_of()
    assert "ssh-agent" not in gated(scan)
    assert "cooldown" in finding(scan, "ssh-agent")["manual_reason"]


def test_manual_button_needs_exact_approval(live):
    proposal = gated(scan_of())["ssh-agent"]
    other = {**build_approval_request(ACTION, target_process="tzautoupdate"), "approved": True}
    for approval in (None, other, proposal["approval_request"]):        # missing, other service, unapproved
        assert approval_dispatch.dispatch_approved_repair(proposal, {}, approval, "OS")["status"] \
            == "awaiting_approval"
    assert live["calls"] == []


def test_manual_button_runs_without_the_ai_and_changes_only_the_startup_type(live):
    proposal = gated(scan_of())["ssh-agent"]
    with patch("healing.safety_gate._is_admin", return_value=True), \
            patch("healing.os_command.is_administrator", return_value=True):
        result = approval_dispatch.dispatch_approved_repair(
            proposal, {}, {**proposal["approval_request"], "approved": True}, "OS")
    assert result["status"] == "completed", result
    assert live["calls"] == [["sc.exe", "config", "ssh-agent", "start=", "demand"]]   # never "sc start"
    assert live["record"]["start_type"] == "manual"


def test_forged_decision_for_a_protected_service_never_runs(live):
    forged = {"selected_action": ACTION, "target_process": "RemoteRegistry", "target_device": None,
              "ai_evaluated_service_start": True}
    approval = {**build_approval_request(ACTION, target_process="RemoteRegistry"), "approved": True}
    with patch("healing.safety_gate._is_admin", return_value=True), \
            patch("healing.os_command.is_administrator", return_value=True):
        result = approval_dispatch.dispatch_approved_repair(forged, {}, approval, "OS")
    assert result["status"] == "blocked" and live["calls"] == []


# ---------------------------------------------------------- AI + validation
def context(name="ssh-agent"):
    scan = scan_of()
    item = finding(scan, name)
    candidate = gated(scan)[name]
    investigation = agent_controller.execute_investigation("investigate_service_inventory", {}, scan["report"])
    rows = investigation["result"]["services"]
    index = next(i for i, row in enumerate(rows) if row["service"]["name"] == name)
    return scan, item, candidate, investigation, index


def evaluation(**changes):
    value = {"purpose": "Holds SSH keys for the OpenSSH client.", "role": "Developer tool.",
             "core_or_security_critical": False, "expected_state": "stopped_when_idle",
             "trigger_start_assessment": "Not trigger-started.", "dependency_assessment": "No dependencies.",
             "failure_evidence_assessment": "Disabled by default; the user needs it.",
             "recommendation": "enable"}
    value.update(changes)
    return value


def decision_for(item, candidate, index, *, refs=None, name="ssh-agent", **changes):
    refs = refs if refs is not None else [
        {"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
        for field in ("name", "start_type")]
    decision = {
        "issue_id": agent_controller._os_finding_id(item), "diagnosis": f"{name} is disabled.",
        "supporting_evidence": refs, "possible_causes": ["Windows default"], "unknowns": [],
        "repair_required": True, "selected_action": ACTION, "candidate_id": candidate["proposal_id"],
        "target": {"service_name": name}, "parameters": {}, "reason": "Needed and not critical.",
        "confidence": "medium", "manual_review": {"required": False, "recommendation": ""},
        "service_evaluation": evaluation(),
    }
    decision.update(changes)
    return decision


def validate(decision, item, scan, investigation, *, admin=True, proposals=None):
    system_data = {"os_findings": [item],
                   "os_proposals": proposals if proposals is not None
                   else scan["proposals"] + scan["ai_gated_candidates"]}
    with patch("healing.os_command.is_administrator", return_value=admin):
        return agent_controller.validate_os_decision(
            decision, system_data, [{"tool": "investigate_service_inventory", "result": investigation}])


def is_rejected(result):
    return result.get("selected_action") != ACTION or result.get("status") == "manual_review"


def test_inventory_tool_shows_python_enable_limits():
    *_, investigation, index = context()
    row = investigation["result"]["services"][index]
    assert row["python_startup_enable_policy"] == {
        "eligible_for_ai_enable": True, "blocked_reasons": [], "target_start_type": "manual",
        "user_listed_as_wanted": True}


def test_valid_ai_recommendation_passes_validation():
    scan, item, candidate, investigation, index = context()
    result = validate(decision_for(item, candidate, index), item, scan, investigation)
    assert result["selected_action"] == ACTION
    assert result["target_process"] == "ssh-agent"
    assert result["service_evaluation"]["recommendation"] == "enable"
    assert "requires_ai_decision" not in result


@pytest.mark.parametrize("bad", [
    {"service_evaluation": None},
    {"service_evaluation": evaluation(recommendation="leave_alone")},
    {"service_evaluation": evaluation(recommendation="start")},
    {"service_evaluation": evaluation(core_or_security_critical=True)},
    {"confidence": "low"},
    {"target": {"service_name": "tzautoupdate"}},
])
def test_incomplete_or_negative_ai_decisions_are_rejected(bad):
    scan, item, candidate, investigation, index = context()
    decision = decision_for(item, candidate, index)
    decision.update(bad)
    if decision["service_evaluation"] is None:
        decision.pop("service_evaluation")
    assert is_rejected(validate(decision, item, scan, investigation))


@pytest.mark.parametrize("drop", ["name", "start_type"])
def test_each_required_citation_is_enforced(drop):
    scan, item, candidate, investigation, index = context()
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{index}/service/{field}"}
            for field in ("name", "start_type") if field != drop]
    assert is_rejected(validate(decision_for(item, candidate, index, refs=refs), item, scan, investigation))


def test_ai_validated_enable_runs_only_with_exact_approval_and_changes_only_startup_type(live):
    scan, item, candidate, investigation, index = context()
    validated = validate(decision_for(item, candidate, index), item, scan, investigation)
    assert validated["selected_action"] == ACTION
    assert validated["service_evaluation"]["recommendation"] == "enable"
    other = {**build_approval_request(ACTION, target_process="tzautoupdate"), "approved": True}
    for approval in (None, other, candidate["approval_request"]):         # missing, other service, unapproved
        assert approval_dispatch.dispatch_approved_repair(validated, {}, approval, "OS")["status"] \
            == "awaiting_approval"
    assert live["calls"] == []
    with patch("healing.safety_gate._is_admin", return_value=True), \
            patch("healing.os_command.is_administrator", return_value=True):
        result = approval_dispatch.dispatch_approved_repair(
            validated, {}, {**candidate["approval_request"], "approved": True}, "OS")
    assert result["status"] == "completed", result
    assert live["calls"] == [["sc.exe", "config", "ssh-agent", "start=", "demand"]]   # never "sc start"
    assert live["record"]["start_type"] == "manual"


def test_admin_and_cooldown_are_enforced():
    scan, item, candidate, investigation, index = context()
    assert is_rejected(validate(decision_for(item, candidate, index), item, scan, investigation, admin=False))
    os_recovery_cooldown.record(ACTION, "ssh-agent")
    assert is_rejected(validate(decision_for(item, candidate, index), item, scan, investigation))


def test_protected_finding_is_rejected_even_if_the_ai_says_enable():
    scan = scan_of()
    item = finding(scan, "RemoteRegistry")
    candidate = {**gated(scan)["ssh-agent"], "target_process": "RemoteRegistry",
                 "finding_target": "RemoteRegistry"}
    investigation = agent_controller.execute_investigation("investigate_service_inventory", {}, scan["report"])
    rows = investigation["result"]["services"]
    index = next(i for i, row in enumerate(rows) if row["service"]["name"] == "RemoteRegistry")
    decision = decision_for(item, candidate, index, name="RemoteRegistry")
    assert is_rejected(validate(decision, item, scan, investigation, proposals=[candidate]))


def test_validated_enable_can_be_prepared_but_is_never_pre_approved():
    scan, item, candidate, investigation, index = context()
    with patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.safety_gate._is_admin", return_value=True):
        prepared = os_repairs.prepare_os_ai_approval(
            scan, decision_for(item, candidate, index),
            [{"tool": "investigate_service_inventory", "result": investigation}],
            agent_controller._os_finding_id(item), candidate["proposal_id"])
    assert prepared["status"] == "ready"
    assert prepared["approval_request"]["target_process"] == "ssh-agent"
    assert prepared["approval_request"].get("approved") is not True


def test_prompt_explains_disabled_service_rules():
    captured = {}
    reply = json.dumps({"decisions": []})
    client = MagicMock()
    client.chat.completions.create.side_effect = lambda **kwargs: (captured.update(kwargs) or SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=reply))]))
    scan, item, candidate, investigation, index = context()
    with patch.object(agent_controller, "client", client):
        agent_controller.decide_os_healing_actions(
            {"os_findings": [item], "os_proposals": [candidate]},
            [{"tool": "investigate_service_inventory", "result": investigation}])
    text = json.dumps(captured.get("messages", ""))
    assert "Disabled Windows services" in text and '\\"enable\\"' in text


# -------------------------------------------------------------- execution
@pytest.fixture
def live(monkeypatch):
    state = {"record": {"name": "ssh-agent", "display_name": "OpenSSH Authentication Agent",
                        "start_type": "disabled", "binary_path": SSH_PATH}, "apply": True, "calls": []}

    def run(argv, timeout=30):
        state["calls"].append(list(argv))
        if state["apply"]:
            state["record"]["start_type"] = {"demand": "manual", "auto": "automatic"}[argv[-1]]
        return {"returncode": 0, "stdout": "[SC] ChangeServiceConfig SUCCESS", "stderr": ""}
    monkeypatch.setattr(svc, "_live_record", lambda name: dict(state["record"], name=name))
    monkeypatch.setattr(svc, "_start_type", lambda name: state["record"]["start_type"])
    monkeypatch.setattr(svc, "_run", run)
    return state


def enable(name="ssh-agent", approval="auto", admin=True):
    approval = {**build_approval_request(ACTION, target_process=name), "approved": True} \
        if approval == "auto" else approval
    return svc.restore_service_startup_type(name, approval=approval, is_administrator=lambda: admin)


def test_enable_sets_manual_and_verifies_without_starting(live):
    result = enable()
    assert live["calls"] == [["sc.exe", "config", "ssh-agent", "start=", "demand"]]
    assert result["status"] == "completed"
    assert "Manual startup type" in result["reason"] and "not started" in result["reason"]
    assert live["record"]["start_type"] == "manual"


def test_verification_fails_when_the_type_stays_disabled(live):
    live["apply"] = False
    assert enable()["status"] == "verification_failed"


def test_enable_needs_exact_approval_and_admin(live):
    assert enable(approval=None)["status"] == "awaiting_approval"
    other = {**build_approval_request(ACTION, target_process="tzautoupdate"), "approved": True}
    assert enable(approval=other)["status"] == "awaiting_approval"
    unapproved = build_approval_request(ACTION, target_process="ssh-agent")
    assert enable(approval=unapproved)["status"] == "awaiting_approval"
    assert enable(admin=False)["status"] == "blocked"
    assert live["calls"] == []


def test_switch_off_blocks(live, monkeypatch):
    monkeypatch.setattr(config, "OS_ALLOW_SERVICE_STARTUP_RESTORE", False)
    assert enable()["status"] == "blocked" and live["calls"] == []


@pytest.mark.parametrize("start_type, status", [("manual", "already_healthy"), ("automatic", "blocked")])
def test_precheck_leaves_non_disabled_services_alone(live, start_type, status):
    live["record"]["start_type"] = start_type
    assert enable()["status"] == status and live["calls"] == []


def test_precheck_blocks_a_live_record_that_became_protected(live, monkeypatch):
    monkeypatch.setattr(config, "SERVICE_STARTUP_ENABLE_OVERRIDES", ())      # "Authentication" now protects
    assert enable()["status"] == "blocked" and live["calls"] == []


@pytest.mark.parametrize("name", ["RemoteRegistry", "VaultSvc", "shpamsvc", "x y", ""])
def test_protected_or_invalid_targets_never_run(live, name):
    assert enable(name)["status"] == "blocked"
    assert live["calls"] == []


def test_single_use_token_blocks_a_second_run():
    used = set()
    assert approval_dispatch.consume_execution_token("token-1", used) is True
    assert approval_dispatch.consume_execution_token("token-1", used) is False


def test_built_in_restore_is_unchanged(live):
    live["record"]["start_type"] = "disabled"
    assert svc.startup_target("wuauserv") == ("demand", "manual")
    assert svc.startup_target("Audiosrv") == ("auto", "automatic")
    assert svc.startup_target("ssh-agent") == ("demand", "manual")
    result = enable("Audiosrv")
    assert live["calls"] == [["sc.exe", "config", "Audiosrv", "start=", "auto"]]
    assert result["status"] == "completed" and "default startup type" in result["reason"]


# --------------------------------------------------------------- AI batch
def test_batch_sends_nothing_unless_requested():
    with patch("agent.agent_controller.decide_os_healing_actions") as decide:
        summary = os_repairs.investigate_disabled_services_batch({}, scan_of())
    assert summary["ai_requests"] == 0 and decide.call_count == 0


def test_batch_sends_one_request_for_eligible_services_only():
    scan = scan_of()
    seen = []

    def fake(system_data, investigations):
        seen.append({item["target"] for item in system_data["os_findings"]})
        return []
    cache = {}
    with patch("agent.agent_controller.decide_os_healing_actions", side_effect=fake):
        summary = os_repairs.investigate_disabled_services_batch(cache, scan, requested=True)
    assert summary["ai_requests"] == 1 and summary["devices_sent"] == 2
    assert seen == [{"ssh-agent", "tzautoupdate"}]
    with patch("agent.agent_controller.decide_os_healing_actions", side_effect=fake):
        again = os_repairs.investigate_disabled_services_batch(cache, scan, requested=True)
    assert again["ai_requests"] == 0                         # each card already has its result


def test_disabled_service_findings_lists_only_eligible():
    assert {item["target"] for item in os_repairs.disabled_service_findings(scan_of())} == {
        "ssh-agent", "tzautoupdate"}


# ------------------------------------------- Stage 1 fixes: exact citations
def test_every_inventory_row_carries_its_own_exact_evidence_paths():
    *_, investigation, _ = context()
    for index, row in enumerate(investigation["result"]["services"]):
        assert row["row_index"] == index
        assert row["evidence_paths"]["name"] == f"/services/{index}/service/name"
        assert row["evidence_paths"]["start_type"] == f"/services/{index}/service/start_type"


def test_copied_evidence_paths_pass_validation():
    scan, item, candidate, investigation, index = context()
    paths = investigation["result"]["services"][index]["evidence_paths"]
    refs = [{"tool": "investigate_service_inventory", "path": paths[field]} for field in ("name", "start_type")]
    result = validate(decision_for(item, candidate, index, refs=refs), item, scan, investigation)
    assert result["selected_action"] == ACTION and result["target_process"] == "ssh-agent"


def test_another_rows_paths_are_still_rejected():
    # Regression: the live AI cited a miscounted row; Python must keep rejecting that.
    scan, item, candidate, investigation, index = context()
    other = next(i for i in range(len(investigation["result"]["services"])) if i != index)
    refs = [{"tool": "investigate_service_inventory", "path": f"/services/{other}/service/{field}"}
            for field in ("name", "start_type")]
    assert is_rejected(validate(decision_for(item, candidate, index, refs=refs), item, scan, investigation))


def test_prompt_allows_service_evaluation_and_marks_gated_candidates():
    captured = {}
    reply = json.dumps({"decisions": []})
    client = MagicMock()
    client.chat.completions.create.side_effect = lambda **kwargs: (captured.update(kwargs) or SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=reply))]))
    scan, item, candidate, investigation, index = context()
    with patch.object(agent_controller, "client", client):
        agent_controller.decide_os_healing_actions(
            {"os_findings": [item], "os_proposals": [candidate]},
            [{"tool": "investigate_service_inventory", "result": investigation}])
    text = captured["messages"][-1]["content"]
    # The decision field list must not forbid service_evaluation ("exactly these fields").
    assert "service_evaluation (the object described above; required there" in text
    assert "your_decision_must_include" in text and "evidence_paths" in text


def test_disabled_services_are_sent_in_small_batches():
    services = [rec("RpcSs", "running", "automatic")] + [rec(f"Svc{i}") for i in range(7)]
    scan = scan_of(services)
    sizes = []

    def fake(system_data, investigations):
        sizes.append(len(system_data["os_findings"]))
        return []
    with patch("agent.agent_controller.decide_os_healing_actions", side_effect=fake):
        summary = os_repairs.investigate_disabled_services_batch({}, scan, requested=True)
    assert sizes == [3, 3, 1] and summary["ai_requests"] == 3 and summary["devices_sent"] == 7


def test_ai_is_told_which_services_you_listed_but_python_checks_are_unchanged():
    *_, investigation, index = context()
    rows = investigation["result"]["services"]
    flags = {row["service"]["name"]: row["python_startup_enable_policy"]["user_listed_as_wanted"]
             for row in rows if "python_startup_enable_policy" in row}
    assert flags["ssh-agent"] is True and flags["tzautoupdate"] is False
    # The AI's "core or security-critical" verdict still blocks, whatever the user listed.
    scan, item, candidate, investigation, index = context()
    decision = decision_for(item, candidate, index)
    decision["service_evaluation"] = evaluation(core_or_security_critical=True)
    assert is_rejected(validate(decision, item, scan, investigation))


# ------------------------------- repair option + AI recommendation side by side
def ai_entry(action, recommendation=None, *, critical=False, reason="Reason from the AI.", source="ai"):
    decision = {"issue_id": "x", "selected_action": action, "reason": reason, "diagnosis": "Diagnosis.",
                "confidence": "medium", "repair_required": action == ACTION,
                "manual_review": {"required": action != ACTION, "recommendation": ""}}
    if recommendation:
        decision["service_evaluation"] = evaluation(recommendation=recommendation,
                                                    core_or_security_critical=critical)
    return {"decision_source": source, "status": "ready" if action == ACTION else "manual_review",
            "investigations": [], "decision": decision}


def test_ai_advice_is_shown_correctly():
    assert os_repairs.enable_service_ai_advice(None) is None                       # not asked yet
    good = os_repairs.enable_service_ai_advice(ai_entry(ACTION, "enable"))
    assert good["level"] == "success" and good["ai_recommends"] is True and "recommends enabling" in good["text"]
    against = os_repairs.enable_service_ai_advice(ai_entry("no_action", "leave_alone", critical=True,
                                                           reason="It holds SSH keys."))
    assert against["level"] == "warning"
    assert "decided not to enable" in against["text"] and "leave it disabled" in against["text"]
    assert "security-critical" in against["text"] and "It holds SSH keys." in against["text"]
    assert against["ai_recommends"] is False and "manual Enable Service (Manual) button is still available" \
        in against["text"]
    unvalidated = os_repairs.enable_service_ai_advice(ai_entry(ACTION, "enable", source="ai_rejected"))
    assert unvalidated["ai_recommends"] is False               # only a Python-validated "enable" counts
    rejected = os_repairs.enable_service_ai_advice(ai_entry("manual_review", source="ai_rejected",
                                                            reason="Evidence missing."))
    assert rejected["level"] == "warning" and "manual review" in rejected["text"]


def test_manual_button_stays_after_the_ai_says_no():
    scan = scan_of()
    before = dict(gated(scan))

    def fake(system_data, investigations):
        return [{"issue_id": agent_controller._os_finding_id(item), "selected_action": "manual_review",
                 "reason": "Not sure.", "repair_required": False, "confidence": "low",
                 "manual_review": {"required": True, "recommendation": ""}}
                for item in system_data["os_findings"]]
    cache = {}
    with patch("agent.agent_controller.decide_os_healing_actions", side_effect=fake):
        os_repairs.investigate_disabled_services_batch(cache, scan, requested=True)
    assert gated(scan) == before                                     # the manual button stays
    assert cache and all(os_repairs.enable_service_ai_advice(entry)["ai_recommends"] is False
                         for entry in cache.values())


PROJECT = __import__("pathlib").Path(__file__).resolve().parent


def render_card(ai_result):
    import ast
    from streamlit.testing.v1 import AppTest
    scan = scan_of()
    issue, proposal = finding(scan, "ssh-agent"), gated(scan)["ssh-agent"]
    if ai_result:
        ai_result = json.loads(json.dumps(ai_result))
        ai_result["decision"]["issue_id"] = agent_controller._os_finding_id(issue)
        ai_result["decision"]["candidate_id"] = proposal["proposal_id"]
    source = (PROJECT / "dashboard" / "app.py").read_text(encoding="utf-8")
    func = next(node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "render_os_finding")
    button_helper = next(node for node in ast.parse(source).body
                         if isinstance(node, ast.FunctionDef) and node.name == "action_button")
    script = f'''
import sys, json, threading
sys.path.insert(0, {str(PROJECT)!r})
import streamlit as st
from dashboard.os_repairs import (DECISION_SOURCE_LABELS, enable_service_ai_advice, os_ai_cache_key,
    os_ai_presentation, os_scan_generation, os_finding_render_identity, os_repair_action_label,
    os_repair_button_keys, service_evaluation_view, service_failure_memory_view,
    service_start_outcome_lines, service_start_path)
_REPAIR_LOCK = threading.Lock()
from healing.read_only import read_only_enabled
READ_ONLY_BUTTON_HELP = "read-only"
{ast.get_source_segment(source, button_helper)}
def _fail(*a, **k): raise AssertionError("backend call during render")
def administrator_status(): return {{"is_admin": True}}
get_or_run_os_ai_investigation = explain_os_issue = execute_pending = reject_pending = _fail
collect_os_repair_scan = prepare_os_ai_approval = stage_os_ai_approval = _fail
execute_staged_os_ai_repair = collect_os_finding_investigations = prune_os_ai_cache = _fail
{ast.get_source_segment(source, func)}
issue = json.loads({json.dumps(json.dumps(issue, default=str))})
proposal = json.loads({json.dumps(json.dumps(proposal, default=str))})
scan = {{"report": {{}}, "issues": [issue], "proposals": [proposal], "ai_gated_candidates": []}}
st.session_state["os_repair_scan"] = scan
st.session_state["snapshot"] = {{}}
cache = {{}}
ai = json.loads({json.dumps(json.dumps(ai_result))})
if ai:
    cache[os_ai_cache_key(scan, issue, proposal)] = ai
st.session_state["os_ai_investigation_cache"] = cache
render_os_finding(issue, proposal, render_id="t")
'''
    app = AppTest.from_string(script, default_timeout=60).run()
    assert not app.exception, app.exception
    text = " | ".join([m.value for m in app.markdown] + [c.value for c in app.caption]
                      + [w.value for w in app.warning] + [s.value for s in app.success])
    buttons = {button.label: button.disabled for button in app.button}
    return text, buttons, [w.value for w in app.warning]


def test_card_shows_manual_button_and_ai_rejection_together():
    text, buttons, warnings = render_card(ai_entry("no_action", "leave_alone", critical=True,
                                                   reason="It holds SSH keys."))
    assert buttons.get("Approve & Repair") is False                       # manual button, clickable
    assert "Disabled → Manual" in text and "not started" in text
    assert any("AI decision" in item and "decided not to enable" in item and "It holds SSH keys." in item
               for item in warnings)
    assert "Approve Repair" not in buttons                                 # no AI approval when it says no


def test_card_shows_manual_button_and_the_ai_approval_when_the_ai_says_enable():
    text, buttons, _ = render_card(ai_entry(ACTION, "enable"))
    assert buttons.get("Approve & Repair") is False
    assert buttons.get("Approve Repair") is False                         # the AI's own decision path
    assert "The AI recommends enabling this service" in text


def test_card_shows_manual_button_before_any_ai_decision():
    text, buttons, _ = render_card(None)
    assert buttons.get("Approve & Repair") is False and "AI decision: not requested yet" in text
