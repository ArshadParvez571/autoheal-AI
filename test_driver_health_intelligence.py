"""Driver Health Intelligence (Stage 2): inventory, health states, batched AI, dashboard.

Every Windows command and every AI reply is faked. No device is queried,
enabled, disabled, rescanned or reinstalled, and no OpenRouter request is sent.
"""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import config
from agent import agent_controller
from dashboard import os_repairs
from diagnosis import driver_health as dh
from healing import os_driver_healing, os_recovery_cooldown
from monitoring import os_device_health

PORT_ID = r"ACPI\PNP0501\1"
USB_ID = r"USB\VID_174F&PID_243F\200901010001"
AMD_ID = r"PCI\VEN_1022&DEV_15E2&SUBSYS_381B17AA&REV_01\4&20c24d55&0&0541"
TIMER_ID = r"ACPI\PNP0100\4&11493e97&0"
MOUSE_ID = r"HID\VID_046D&PID_C077\7&1"
SNAPSHOT_ID = r"STORAGE\VOLUMESNAPSHOT\HARDDISKVOLUMESNAPSHOT1"
ROOT_ID = r"HTREE\ROOT\0"


# ------------------------------------------------------------------ XML fakes
def device_xml(instance_id, name, device_class, status="Started", *, driver="machine.inf",
               signer="Microsoft Windows", problem=None, property_code=None, installed=True):
    escaped = instance_id.replace("&", "&amp;")
    problem_xml = "" if problem is None else f"<ProblemCode>{problem}</ProblemCode>"
    driver_xml = "" if driver is None else f"<DriverName>{driver}</DriverName>"
    prop = "" if property_code is None else (
        '<Properties><Property Key="DEVPKEY_Device_ProblemCode" Type="UInt32">'
        f"<Value>{property_code}</Value></Property></Properties>")
    matching = ""
    if driver is not None and installed:
        signer_xml = "" if signer is None else f"<SignerName>{signer}</SignerName>"
        matching = (f'<MatchingDrivers><DriverName DriverName="{driver}"><ProviderName>Microsoft</ProviderName>'
                    f"<ClassName>{device_class}</ClassName>{signer_xml}"
                    "<Status>BestRanked/Installed</Status></DriverName></MatchingDrivers>")
    return (f'<Device InstanceId="{escaped}"><DeviceDescription>{name}</DeviceDescription>'
            f"<ClassName>{device_class}</ClassName><Status>{status}</Status>{problem_xml}{driver_xml}"
            f"<HardwareIds><HardwareId>{escaped}</HardwareId></HardwareIds>{matching}{prop}</Device>")


def wrap(*devices):
    return '<?xml version="1.0" encoding="utf-8"?>\n<PnpUtil>' + "".join(devices) + "</PnpUtil>"


HEALTHY_TIMER = device_xml(TIMER_ID, "System timer", "System", status="Stopped")       # resource-only: normal
HEALTHY_MOUSE = device_xml(MOUSE_ID, "HID-compliant mouse", "Mouse", driver="msmouse.inf")
SNAPSHOT = device_xml(SNAPSHOT_ID, "Generic volume shadow copy", "VolumeSnapshot", driver="volsnap.inf")
TREE_ROOT = device_xml(ROOT_ID, "Unknown", "Unknown", driver=None)
PORT_DISABLED = device_xml(PORT_ID, "Communications Port (COM1)", "Ports", status="Disabled",
                           driver="msports.inf", property_code="0x00000016")
AMD_NO_DRIVER = device_xml(AMD_ID, "Multimedia Controller", "Unknown", status="Problem", driver=None,
                           problem=28)


def inventory_of(*devices):
    return {"read_only": True, "devices": os_device_health.parse_pnputil_inventory(wrap(*devices)),
            "errors": [], "collected_at": "2026-12-08T10:00:00+00:00"}


def problems_of(*devices):
    return {"devices": os_device_health.parse_pnputil_devices(wrap(*devices)), "summary": {}, "errors": []}


@pytest.fixture(autouse=True)
def safe_world():
    """Fail on any real command, device change or real AI client."""
    def refuse(*args, **kwargs):
        raise AssertionError("no real command may run in this test")
    os_recovery_cooldown.clear()
    with patch.object(subprocess, "run", refuse), \
            patch.object(os_driver_healing, "_powershell", refuse), \
            patch.object(os_driver_healing, "_run", refuse):
        yield
    os_recovery_cooldown.clear()


# ---------------------------------------------------------------- inventory
def test_inventory_keeps_healthy_devices_and_reads_driver_and_signer():
    devices = {item["instance_id"]: item for item in inventory_of(HEALTHY_MOUSE, HEALTHY_TIMER, AMD_NO_DRIVER)["devices"]}
    mouse = devices[MOUSE_ID]
    assert mouse["config_manager_error_code"] == 0 and mouse["has_error"] is False
    assert mouse["pnputil_status"] == "Started" and mouse["driver_name"] == "msmouse.inf"
    assert mouse["installed_driver_package"]["signer"] == "Microsoft Windows"
    assert devices[AMD_ID]["config_manager_error_code"] == 28 and devices[AMD_ID]["has_error"] is True


def test_inventory_reads_the_disabled_code_from_the_property():
    device = inventory_of(PORT_DISABLED)["devices"][0]
    assert device["config_manager_error_code"] == 22 and device["pnputil_status"] == "Disabled"


def test_problem_parser_output_is_unchanged_by_the_refactor():
    devices = os_device_health.parse_pnputil_devices(wrap(HEALTHY_MOUSE, PORT_DISABLED, AMD_NO_DRIVER))
    assert [item["instance_id"] for item in devices] == [PORT_ID, AMD_ID]
    assert set(devices[0]) == {"name", "device_class", "status", "config_manager_error_code", "problem_status",
                               "instance_id", "hardware_ids", "manufacturer", "installed_driver",
                               "matching_drivers", "has_error"}
    assert all(item["has_error"] is True for item in devices)


def _fake_pnputil(xml, calls, returncode=0):
    def run(argv, **kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(args=argv, returncode=returncode, stdout=xml, stderr="")
    return run


def test_get_device_inventory_runs_one_read_only_pnputil_query():
    calls = []
    with patch.object(os_device_health.platform, "system", return_value="Windows"), \
            patch.object(os_device_health.subprocess, "run", _fake_pnputil(wrap(HEALTHY_MOUSE, AMD_NO_DRIVER), calls)):
        result = os_device_health.get_device_inventory()
    assert calls == [["pnputil.exe", "/enum-devices", "/connected", "/deviceids", "/drivers", "/format", "xml"]]
    assert result["read_only"] is True and result["summary"]["device_count"] == 2 and result["errors"] == []


@pytest.mark.parametrize("returncode, xml", [(1, ""), (0, "not xml"), (0, "<PnpUtil><Device")])
def test_inventory_failures_are_reported_not_raised(returncode, xml):
    with patch.object(os_device_health.platform, "system", return_value="Windows"), \
            patch.object(os_device_health.subprocess, "run", _fake_pnputil(xml, [], returncode)):
        result = os_device_health.get_device_inventory()
    assert result["devices"] == [] and result["errors"]


def test_inventory_timeout_is_reported():
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired("pnputil.exe", 30)
    with patch.object(os_device_health.platform, "system", return_value="Windows"), \
            patch.object(os_device_health.subprocess, "run", slow):
        assert "TimeoutExpired" in os_device_health.get_device_inventory()["errors"][0]


def test_inventory_never_runs_off_windows():
    with patch.object(os_device_health.platform, "system", return_value="Linux"):
        result = os_device_health.get_device_inventory()
    assert result["devices"] == [] and "only on Windows" in result["errors"][0]


# ------------------------------------------------------------ health states
def state_of(xml, problems=None):
    health = dh.build_driver_health(inventory_of(xml), problems)
    for state in (dh.FAULTY, dh.SUSPICIOUS, dh.HEALTHY, dh.EXCLUDED):
        if health[state]:
            return state, health[state][0]
    raise AssertionError("device missing")


@pytest.mark.parametrize("xml", [HEALTHY_MOUSE, HEALTHY_TIMER])
def test_started_and_resource_only_stopped_devices_are_healthy(xml):
    assert state_of(xml)[0] == dh.HEALTHY


def test_problem_code_and_disabled_status_are_faulty():
    assert state_of(AMD_NO_DRIVER)[0] == dh.FAULTY
    state, entry = state_of(PORT_DISABLED)
    assert state == dh.FAULTY and entry["problem_code"] == 22


def test_excluded_classes_and_tree_root_are_excluded():
    assert state_of(SNAPSHOT)[0] == dh.EXCLUDED
    assert state_of(TREE_ROOT)[0] == dh.EXCLUDED


def test_a_device_with_a_problem_code_is_never_excluded():
    broken_snapshot = device_xml(SNAPSHOT_ID, "Generic volume shadow copy", "VolumeSnapshot",
                                 status="Problem", problem=10)
    assert state_of(broken_snapshot)[0] == dh.FAULTY


@pytest.mark.parametrize("xml, words", [
    (device_xml(MOUSE_ID, "Mouse", "Mouse", driver=None), "no installed driver"),
    (device_xml(MOUSE_ID, "Mouse", "Mouse", signer=None), "no signer"),
    (device_xml(MOUSE_ID, "Mouse", "Mouse", status="Weird"), "unrecognised status"),
])
def test_suspicious_signals(xml, words):
    state, entry = state_of(xml)
    assert state == dh.SUSPICIOUS and words in " ".join(entry["reasons"])
    assert entry["problem_code"] == 0 and entry["allowed_operations"] == []      # never repairable


def test_suspicious_reasons_never_claim_corruption():
    _, entry = state_of(device_xml(MOUSE_ID, "Mouse", "Mouse", signer=None))
    assert "corrupt" not in " ".join(entry["reasons"]).casefold()


def test_summary_counts_and_problem_scan_codes_are_authoritative():
    health = dh.build_driver_health(inventory_of(HEALTHY_MOUSE, HEALTHY_TIMER, SNAPSHOT, PORT_DISABLED,
                                                 AMD_NO_DRIVER), problems_of(PORT_DISABLED, AMD_NO_DRIVER))
    assert health["summary"] == {"present": 5, "monitored": 4, "healthy": 2, "faulty": 2,
                                 "suspicious": 0, "excluded": 1}
    assert {item["problem_code"] for item in health["faulty"]} == {22, 28}
    assert all("record" not in item for item in health["healthy"] + health["excluded"])


def test_a_problem_device_missing_from_the_inventory_is_still_faulty():
    health = dh.build_driver_health(inventory_of(HEALTHY_MOUSE), problems_of(AMD_NO_DRIVER))
    assert [item["instance_id"] for item in health["faulty"]] == [AMD_ID]


def test_protected_faulty_device_keeps_its_protection():
    health = dh.build_driver_health(inventory_of(AMD_NO_DRIVER), problems_of(AMD_NO_DRIVER))
    assert health["faulty"][0]["critical_reasons"] and health["faulty"][0]["allowed_operations"] == []


def test_missing_inventory_is_reported_as_unavailable():
    health = dh.build_driver_health(None, None)
    assert health["available"] is False and health["errors"] and health["summary"]["present"] == 0


def test_only_faulty_and_suspicious_devices_go_to_the_ai():
    health = dh.build_driver_health(inventory_of(HEALTHY_MOUSE, SNAPSHOT, AMD_NO_DRIVER,
                                                 device_xml(USB_ID, "Odd", "USB", driver=None)))
    assert {item["instance_id"] for item in dh.devices_for_ai(health)} == {AMD_ID, USB_ID}


# --------------------------------------------------------------- AI batches
def scan_with(*devices, problems=None):
    problem_devices = problems if problems is not None else [d for d in devices if d in (PORT_DISABLED, AMD_NO_DRIVER)]
    report = {"services": {"services": []}, "event_logs": {"events": []},
              "hardware": {"manufacturer": "LENOVO", "errors": []},
              "device_health": problems_of(*problem_devices), "device_inventory": inventory_of(*devices),
              "system": {"collected_at": "2026-12-08T10:00:00+00:00"}}
    with patch("dashboard.os_repairs.auto_repair.preview_temp_cleanup", return_value={"file_count": 0}):
        scan = os_repairs.collect_os_repair_scan(report=report)
    return scan, os_repairs.driver_health_view(scan)


def _reply(decisions):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content=json.dumps({"decisions": decisions})))], usage=None)


def _manual(issue_id, diagnosis="Review it manually."):
    return {"issue_id": issue_id, "diagnosis": diagnosis, "supporting_evidence": [], "possible_causes": [],
            "unknowns": [], "repair_required": False, "selected_action": "manual_review", "candidate_id": None,
            "target": {}, "parameters": {}, "reason": diagnosis, "confidence": "medium",
            "manual_review": {"required": True, "recommendation": diagnosis}}


def _all_manual_client():
    client = MagicMock()

    def create(**kwargs):
        data = json.loads(kwargs["messages"][-1]["content"].split("INPUT DATA:\n", 1)[1])
        return _reply([_manual(item["issue_id"]) for item in data["findings"]])
    client.chat.completions.create.side_effect = create
    return client


def run_batch(scan, health, client, **kwargs):
    cache = kwargs.pop("cache", {})
    with patch.object(agent_controller, "client", client), \
            patch("healing.os_command.is_administrator", return_value=True), \
            patch("healing.os_device_healing._is_administrator", return_value=True):
        outcome = os_repairs.investigate_driver_health_batch(cache, scan, health, **kwargs)
    return outcome, cache


def test_nothing_is_sent_unless_requested():
    scan, health = scan_with(HEALTHY_MOUSE, AMD_NO_DRIVER)
    client = _all_manual_client()
    outcome, cache = run_batch(scan, health, client)
    assert client.chat.completions.create.call_count == 0 and cache == {} and outcome["ai_requests"] == 0


def test_nothing_is_sent_when_every_device_is_healthy():
    scan, health = scan_with(HEALTHY_MOUSE, HEALTHY_TIMER)
    client = _all_manual_client()
    outcome, _ = run_batch(scan, health, client, requested=True)
    assert client.chat.completions.create.call_count == 0 and outcome["skipped_reason"]


def test_one_request_carries_every_flagged_device_and_no_healthy_one():
    odd = device_xml(USB_ID, "Odd USB gadget", "USB", driver=None)
    scan, health = scan_with(HEALTHY_MOUSE, HEALTHY_TIMER, AMD_NO_DRIVER, PORT_DISABLED, odd)
    client = _all_manual_client()
    results = {}
    outcome, cache = run_batch(scan, health, client, requested=True, results=results)
    assert client.chat.completions.create.call_count == 1 and outcome["devices_sent"] == 3
    prompt = client.chat.completions.create.call_args.kwargs["messages"][-1]["content"]
    data = json.loads(prompt.split("INPUT DATA:\n", 1)[1])
    assert {item["instance_id"] for item in data["findings"]} == {AMD_ID, PORT_ID, USB_ID}
    assert "HID-compliant mouse" not in prompt and "System timer" not in prompt
    assert len(cache) == 2                                     # one card result per faulty device
    assert set(results) == {USB_ID} and results[USB_ID]["decision"]["selected_action"] == "manual_review"


def test_batches_respect_the_batch_size():
    devices = [device_xml(rf"USB\VID_1234&PID_{n:04d}\1", f"Odd {n}", "USB", driver=None) for n in range(7)]
    scan, health = scan_with(*devices)
    client = _all_manual_client()
    outcome, _ = run_batch(scan, health, client, requested=True, max_batch=3, results={})
    assert client.chat.completions.create.call_count == 3 and outcome["batches"] == 3


def test_an_unchanged_batch_on_a_new_scan_reuses_the_ai_answer_and_revalidates():
    memory = {}
    scan, health = scan_with(AMD_NO_DRIVER)
    client = _all_manual_client()
    run_batch(scan, health, client, requested=True, memory=memory)
    scan2, health2 = scan_with(AMD_NO_DRIVER)
    scan2["report"]["system"]["collected_at"] = "2026-12-08T11:00:00+00:00"
    from agent import decision_engine
    with patch.object(decision_engine, "review", wraps=decision_engine.review) as review:
        outcome, cache = run_batch(scan2, health2, client, requested=True, memory=memory)
    assert client.chat.completions.create.call_count == 1          # no second AI request
    assert outcome["reused_batches"] == 1 and outcome["ai_requests"] == 0
    assert review.call_count == 1                                  # Python re-checked the reused answer
    assert next(iter(cache.values()))["batch"]["reused_ai_decision"] is True


def test_already_diagnosed_cards_are_not_sent_again_in_the_same_scan():
    scan, health = scan_with(AMD_NO_DRIVER)
    client = _all_manual_client()
    _, cache = run_batch(scan, health, client, requested=True)
    outcome, _ = run_batch(scan, health, client, requested=True, cache=cache)
    assert client.chat.completions.create.call_count == 1 and outcome["skipped_reason"]


def test_ai_failure_gives_labelled_manual_review_and_is_not_remembered():
    scan, health = scan_with(AMD_NO_DRIVER)
    client = MagicMock()
    client.chat.completions.create.side_effect = RuntimeError("network down")
    memory = {}
    _, cache = run_batch(scan, health, client, requested=True, memory=memory)
    result = next(iter(cache.values()))
    assert result["decision"]["selected_action"] == "manual_review"
    assert os_repairs.os_ai_source_kind(result) != "ai" and memory == {}


def _port_candidate(scan):
    finding = next(item for item in scan["issues"] if item.get("instance_id") == PORT_ID)
    proposal = next(item for item in scan["proposals"] if item.get("target_device") == PORT_ID)
    return finding, proposal


def _enable_decision(finding, proposal, *, target=None):
    return {"issue_id": agent_controller._os_finding_id(finding), "diagnosis": "The COM port is disabled (code 22).",
            "supporting_evidence": [{"tool": "investigate_hardware_devices", "path": "/devices/0/device/instance_id"}],
            "possible_causes": ["Disabled in Device Manager"], "unknowns": [], "repair_required": True,
            "selected_action": "enable_windows_device", "candidate_id": proposal["proposal_id"],
            "target": target or agent_controller._os_candidate_ai_target(proposal), "parameters": {},
            "reason": "Only candidate; the device is disabled.", "confidence": "high",
            "manual_review": {"required": False, "recommendation": ""}}


def test_validated_ai_enable_reaches_the_card_unapproved_and_nothing_runs():
    scan, health = scan_with(PORT_DISABLED)
    finding, proposal = _port_candidate(scan)
    client = MagicMock()
    client.chat.completions.create.return_value = _reply([_enable_decision(finding, proposal)])
    _, cache = run_batch(scan, health, client, requested=True)
    result = cache[os_repairs.os_ai_cache_key(scan, finding, proposal)]
    assert os_repairs.os_ai_source_kind(result) == "ai"
    assert result["decision"]["selected_action"] == "enable_windows_device"
    assert result["decision"].get("approved") is not True
    assert proposal["approval_request"].get("approved") is not True          # still needs the user


def test_ai_cannot_retarget_a_repair_to_another_device():
    scan, health = scan_with(PORT_DISABLED, HEALTHY_MOUSE)
    finding, proposal = _port_candidate(scan)
    client = MagicMock()
    client.chat.completions.create.return_value = _reply(
        [_enable_decision(finding, proposal, target={"device_instance_id": MOUSE_ID})])
    _, cache = run_batch(scan, health, client, requested=True)
    result = cache[os_repairs.os_ai_cache_key(scan, finding, proposal)]
    assert result["decision"]["selected_action"] == "manual_review"
    assert os_repairs.os_ai_source_kind(result) == "ai_rejected"


def test_ai_repair_for_a_suspicious_device_is_rejected():
    odd = device_xml(USB_ID, "Odd USB gadget", "USB", driver=None)
    scan, health = scan_with(PORT_DISABLED, odd)
    _, port_proposal = _port_candidate(scan)
    suspicious = dh.suspicious_finding(health["suspicious"][0])
    client = MagicMock()
    bad = _enable_decision(suspicious, port_proposal, target={"device_instance_id": USB_ID})
    client.chat.completions.create.return_value = _reply([bad])
    results = {}
    run_batch(scan, health, client, requested=True, results=results)
    assert results[USB_ID]["decision"]["selected_action"] == "manual_review"


def test_ai_enable_for_a_protected_device_is_rejected():
    with patch.object(config, "OS_ALLOW_USB_PERIPHERAL_RECOVERY", False):
        usb = device_xml(USB_ID, "USB Composite Device", "USB", status="Disabled", driver="usb.inf",
                         property_code="0x00000016")
        scan, health = scan_with(usb, problems=[usb])
        assert scan["proposals"] == []                                  # Python offers nothing
        finding = next(item for item in scan["issues"] if item.get("instance_id") == USB_ID)
        fake = {"proposal_id": "made-up", "selected_action": "enable_windows_device", "target_device": USB_ID}
        client = MagicMock()
        client.chat.completions.create.return_value = _reply([_enable_decision(finding, fake)])
        _, cache = run_batch(scan, health, client, requested=True)
    result = next(iter(cache.values()))
    assert result["decision"]["selected_action"] == "manual_review"


def test_prompt_no_longer_says_all_driver_changes_are_manual_only():
    scan, health = scan_with(AMD_NO_DRIVER)
    client = _all_manual_client()
    run_batch(scan, health, client, requested=True)
    prompt = client.chat.completions.create.call_args.kwargs["messages"][-1]["content"]
    assert "driver changes, activation" not in prompt
    assert "enable_windows_device, reinstall_device_driver) may be chosen only when" in prompt
    assert 'driver_health_state "suspicious"' in prompt and "Never claim driver or file corruption" in prompt


def test_no_ai_client_gives_manual_fallback_without_error():
    scan, health = scan_with(AMD_NO_DRIVER)
    outcome, cache = run_batch(scan, health, None, requested=True)
    result = next(iter(cache.values()))
    assert result["decision"]["selected_action"] == "manual_review"
    assert os_repairs.os_ai_source_kind(result) == "ai_unavailable"


def test_fingerprint_changes_when_the_fault_changes():
    a = [{"category": "Device", "instance_id": AMD_ID, "error_code": 28}]
    b = [{"category": "Device", "instance_id": AMD_ID, "error_code": 18}]
    assert dh.fingerprint(a) == dh.fingerprint([dict(a[0])]) != dh.fingerprint(b)


# ---------------------------------------------------------------- dashboard
def test_driver_health_section_renders_counts_without_calling_the_ai():
    import ast
    from pathlib import Path
    from streamlit.testing.v1 import AppTest
    project = Path(__file__).resolve().parent
    scan, _ = scan_with(HEALTHY_MOUSE, HEALTHY_TIMER, SNAPSHOT, AMD_NO_DRIVER)
    source = (project / "dashboard" / "app.py").read_text(encoding="utf-8")
    func = next(node for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == "render_driver_health_section")
    script = f'''
import sys, json
sys.path.insert(0, {str(project)!r})
import streamlit as st
from dashboard.os_repairs import DECISION_SOURCE_LABELS, driver_health_view, os_ai_source_kind, os_scan_generation
def investigate_driver_health_batch(*a, **k): raise AssertionError("AI called during render")
{ast.get_source_segment(source, func)}
render_driver_health_section(json.loads({json.dumps(json.dumps(scan, default=str))}))
'''
    app = AppTest.from_string(script, default_timeout=30).run()
    assert not app.exception
    metrics = {item.label: item.value for item in app.metric}
    assert metrics == {"Monitored": "3", "Healthy": "2", "Faulty": "1", "Suspicious": "0", "Excluded": "1"}
    assert any("Diagnose 1 faulty/suspicious device" in button.label for button in app.button)
