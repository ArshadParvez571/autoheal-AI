"""High-CPU service finder and restart: all services, CPU samples and the
PowerShell command are mocked; no real service is touched."""
from types import SimpleNamespace

import pytest

from agent import agent_controller
from healing import auto_repair, service_cpu_healing as svc
from healing.repair_approval import build_approval_request
from healing.repair_registry import get_capability


class FakeServices:
    def __init__(self):
        # name -> (status, pid)
        self.services = {"WSearch": ("running", 900), "SysMain": ("running", 950),
                         "Dnscache": ("running", 1000), "LanmanWorkstation": ("running", 1000),
                         "EventLog": ("running", 1100), "Spooler": ("stopped", None)}
        self.cpu = {900: 60.0, 950: 3.0, 1000: 80.0, 1100: 90.0, 2900: 5.0}
        self.names = {900: "SearchIndexer.exe", 950: "svchost.exe", 1000: "svchost.exe",
                      1100: "svchost.exe", 2900: "SearchIndexer.exe"}
        self.system = [70.0, 40.0]
        self.commands = []
        self.restart_result = {"returncode": 0, "stdout": "", "stderr": ""}
        self.restart_to = ("running", 2900)

    def iter(self):
        return [SimpleNamespace(as_dict=lambda n=name, s=state: {"name": n, "status": s[0], "pid": s[1]})
                for name, state in self.services.items()]

    def get(self, name):
        state = self.services[name]
        return SimpleNamespace(as_dict=lambda: {"name": name, "status": state[0], "pid": state[1]})

    def sample(self, pids, seconds=2):
        system = self.system.pop(0) if self.system else 40.0
        return {pid: (self.cpu[pid], self.names[pid]) for pid in pids if pid in self.cpu}, system

    def powershell(self, script, *, timeout):
        self.commands.append(script)
        self.services["WSearch"] = self.restart_to
        return self.restart_result


@pytest.fixture
def fake(monkeypatch):
    services = FakeServices()
    monkeypatch.setattr(svc.psutil, "win_service_iter", services.iter, raising=False)
    monkeypatch.setattr(svc.psutil, "win_service_get", services.get, raising=False)
    monkeypatch.setattr(svc, "_sample_cpu", services.sample)
    monkeypatch.setattr(svc, "run_powershell", services.powershell)
    monkeypatch.setattr(svc.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(svc, "RUNNING_WAIT_SECONDS", 0)
    monkeypatch.setattr(svc.config, "SERVICE_RESTART_ALLOWLIST", ("WSearch", "SysMain", "Spooler"))
    monkeypatch.setattr(svc.config, "SERVICE_RESTART_MIN_CPU_PERCENT", 25)
    return services


# ---- finder (read-only) -------------------------------------------------------

def test_finder_maps_service_processes_and_marks_restartable(fake):
    report = svc.find_high_cpu_services()
    rows = {row["pid"]: row for row in report["services"]}
    assert rows[900]["restartable"] is True and rows[900]["service_name"] == "WSearch"
    assert rows[1000]["services"] == ["Dnscache", "LanmanWorkstation"]
    assert rows[1000]["restartable"] is False and "several services" in rows[1000]["restart_block_reason"]
    assert rows[1100]["restartable"] is False and "Protected" in rows[1100]["restart_block_reason"]
    assert rows[950]["restartable"] is False and "below" in rows[950]["restart_block_reason"]
    assert [row["pid"] for row in report["services"]] == [1100, 1000, 900, 950]
    assert fake.commands == []


def test_finder_handles_listing_failure(monkeypatch):
    monkeypatch.setattr(svc, "_running_services", lambda: (_ for _ in ()).throw(OSError("denied")))
    assert svc.find_high_cpu_services()["status"] == "failed"


@pytest.mark.parametrize("name, hosted, cpu, expected", [
    ("WSearch", ["WSearch"], 60.0, ""),
    ("EventLog", ["EventLog"], 90.0, "Protected"),
    ("ContosoSync", ["ContosoSync"], 90.0, "Not in SERVICE_RESTART_ALLOWLIST"),
    ("WSearch", ["WSearch", "Other"], 90.0, "several services"),
    ("WSearch", ["WSearch"], None, "below"),
    ("bad name;", ["bad name;"], 90.0, "Invalid"),
])
def test_block_reasons(fake, name, hosted, cpu, expected):
    reason = svc.restart_block_reason(name, hosted, cpu)
    assert (reason == "") if expected == "" else (expected in reason)


def test_denylist_wins_over_allowlist(fake, monkeypatch):
    monkeypatch.setattr(svc.config, "SERVICE_RESTART_ALLOWLIST", ("EventLog",))
    assert "Protected" in svc.restart_block_reason("EventLog", ["EventLog"], 90.0)


def test_unreadable_denylist_blocks_everything(fake, monkeypatch):
    monkeypatch.setattr(svc, "_denied", lambda: None)
    assert svc.restart_block_reason("WSearch", ["WSearch"], 90.0)


# ---- restart --------------------------------------------------------------------

def test_restart_verifies_running_and_cpu_drop(fake):
    result = svc.restart_high_cpu_service("WSearch")
    assert result["status"] == "completed"
    assert (result["old_pid"], result["new_pid"]) == (900, 2900)
    assert result["cpu_verification"]["status"] == "both_improved"
    assert fake.commands == ["Restart-Service -Name 'WSearch' -ErrorAction Stop"]


def test_restart_without_cpu_drop_is_partial(fake):
    fake.cpu[2900] = 60.0
    fake.system = [70.0, 70.0]
    result = svc.restart_high_cpu_service("WSearch")
    assert result["status"] == "partial"


def test_restart_that_leaves_service_stopped_is_failed(fake):
    fake.restart_to = ("stopped", None)
    fake.restart_result = {"returncode": 1, "stdout": "", "stderr": "Cannot start service"}
    result = svc.restart_high_cpu_service("WSearch")
    assert result["status"] == "failed" and "Cannot start service" in result["reason"]


def test_command_success_alone_is_not_recovery(fake):
    fake.restart_to = ("start_pending", None)
    assert svc.restart_high_cpu_service("WSearch")["status"] == "failed"


def test_restart_skipped_when_cpu_already_normal(fake):
    fake.cpu[900] = 4.0
    result = svc.restart_high_cpu_service("WSearch")
    assert result["status"] == "skipped" and fake.commands == []


def test_stopped_service_is_stale(fake):
    result = svc.restart_high_cpu_service("Spooler")
    assert result["status"] == "stale_target" and fake.commands == []


def test_shared_process_is_blocked_at_restart_time(fake):
    fake.services["WSearch"] = ("running", 1000)
    result = svc.restart_high_cpu_service("WSearch")
    assert result["status"] == "blocked" and fake.commands == []


def test_protected_service_never_restarts(fake, monkeypatch):
    monkeypatch.setattr(svc.config, "SERVICE_RESTART_ALLOWLIST", ("EventLog",))
    result = svc.restart_high_cpu_service("EventLog")
    assert result["status"] == "blocked" and fake.commands == []


# ---- router, approval, gate, AI ---------------------------------------------------

def approved(name):
    return {**build_approval_request("restart_high_cpu_service", target_process=name), "approved": True}


def test_router_needs_exact_service_approval(fake):
    result = auto_repair.execute_auto_repair(
        "restart_high_cpu_service", {}, target_process="WSearch", approval=approved("SysMain"))
    assert result["status"] == "awaiting_approval" and fake.commands == []


def test_router_needs_administrator(fake, monkeypatch):
    from healing import safety_gate
    monkeypatch.setattr(safety_gate, "_is_admin", lambda: False)
    result = auto_repair.execute_auto_repair(
        "restart_high_cpu_service", {}, target_process="WSearch", approval=approved("WSearch"))
    assert result["status"] == "blocked" and "administrator" in result["reason"]
    assert fake.commands == []


def test_router_runs_approved_restart_as_admin(fake, monkeypatch):
    from healing import safety_gate
    monkeypatch.setattr(safety_gate, "_is_admin", lambda: True)
    result = auto_repair.execute_auto_repair(
        "restart_high_cpu_service", {}, target_process="WSearch", approval=approved("WSearch"))
    assert result["status"] == "completed"


def test_registry_entry():
    capability = get_capability("restart_high_cpu_service")
    assert capability.domain == "workload" and capability.requires_admin is True


def test_ai_validator_never_accepts_service_restart():
    proposal = {"issue": "High CPU Usage", "selected_action": "restart_high_cpu_service",
                "target_process": "WSearch", "reason": "r"}
    assert agent_controller.validate_decision(proposal, {"cpu": 95}, [])["selected_action"] == "manual_review"
