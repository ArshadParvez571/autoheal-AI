"""Process sampler: storage, leak and persistent-CPU analysis (synthetic data only)."""
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from monitoring import process_sampler as ps

NOW = 1_800_000_000.0


def sample(t, *rows):
    return {"t": t, "cores": 8, "interval": 1.0,
            "processes": [{"pid": pid, "name": name, "ct": 100.0, "cpu": cpu,
                           "rss_mb": mem, "private_mb": mem} for pid, name, cpu, mem in rows]}


def leak_series(name="leaky.exe", start=500.0, step=60.0, count=8, every=120, pid=4321):
    """`count` samples, `every` seconds apart, ending one minute before NOW."""
    first = NOW - 60 - every * (count - 1)
    return [sample(first + i * every, (pid, name, 2.0, start + i * step)) for i in range(count)]


# ---- memory leaks ------------------------------------------------------------------------

def test_steady_growth_is_a_leak():
    leaks = ps.find_memory_leaks(leak_series(), NOW)
    assert len(leaks) == 1
    leak = leaks[0]
    assert (leak["pid"], leak["name"], leak["first_mb"], leak["last_mb"]) == (4321, "leaky.exe", 500.0, 920.0)
    assert leak["growth_mb"] == 420.0 and leak["rise_share"] == 1.0
    assert leak["growth_mb_per_hour"] == pytest.approx(1800, rel=0.01)


def test_big_but_flat_app_is_not_a_leak():
    assert ps.find_memory_leaks(leak_series(start=3000, step=0), NOW) == []


def test_small_growth_is_not_a_leak():
    assert ps.find_memory_leaks(leak_series(step=10), NOW) == []          # 70 MB total


def test_too_short_span_is_not_a_leak():
    assert ps.find_memory_leaks(leak_series(every=30), NOW) == []          # 3.5 minutes


def test_too_few_samples_is_not_a_leak():
    assert ps.find_memory_leaks(leak_series(count=4, every=400, step=150), NOW) == []


def test_sawtooth_memory_is_not_a_leak():
    series = leak_series(count=10)
    for index, item in enumerate(series):
        item["processes"][0]["private_mb"] = 500 + (index % 2) * 400 + index * 25
    assert ps.find_memory_leaks(series, NOW) == []


def test_old_evidence_is_ignored():
    assert ps.find_memory_leaks(leak_series(), NOW + 3600) == []


def test_protected_process_is_never_reported():
    assert ps.find_memory_leaks(leak_series(name="lsass.exe"), NOW) == []


def test_a_restarted_process_with_same_pid_is_a_new_instance():
    series = leak_series()
    for item in series[4:]:
        item["processes"][0]["ct"] = 999.0                                 # new start time
    assert ps.find_memory_leaks(series, NOW) == []


def test_rss_is_used_when_private_memory_is_missing():
    series = leak_series()
    for item in series:
        item["processes"][0]["private_mb"] = None
    assert len(ps.find_memory_leaks(series, NOW)) == 1


# ---- persistent CPU spikes ------------------------------------------------------------------

def spike_series(cpus, every=10, pid=777, name="runaway.exe"):
    first = NOW - 5 - every * (len(cpus) - 1)
    return [sample(first + i * every, (pid, name, cpu, 100.0)) for i, cpu in enumerate(cpus)]


def test_sustained_high_cpu_is_a_spike():
    spikes = ps.find_cpu_spikes(spike_series([90, 95, 88, 92, 97, 91, 90, 93]), NOW)
    assert len(spikes) == 1
    assert spikes[0]["span_seconds"] == 70 and spikes[0]["high_share"] == 1.0


def test_short_burst_is_not_a_spike():
    assert ps.find_cpu_spikes(spike_series([90, 95, 92, 91]), NOW) == []    # 30 s


def test_mostly_idle_is_not_a_spike():
    assert ps.find_cpu_spikes(spike_series([90, 5, 4, 90, 3, 6, 90, 5]), NOW) == []


def test_missing_from_top_list_counts_as_not_high():
    series = spike_series([90, 95, 88, 92, 97, 91, 90, 93])
    for item in series[2:6]:
        item["processes"] = []                                              # dropped out of the top
    assert ps.find_cpu_spikes(series, NOW) == []


def test_spike_outside_the_window_is_ignored():
    assert ps.find_cpu_spikes(spike_series([90] * 8), NOW + 3600) == []


def test_protected_spike_is_never_reported():
    assert ps.find_cpu_spikes(spike_series([90] * 8, name="csrss.exe"), NOW) == []


# ---- storage --------------------------------------------------------------------------------

def test_append_and_load_round_trip_skips_bad_and_old_lines():
    ps.append_samples([sample(NOW - 10, (1, "a.exe", 1.0, 10.0))])
    with open(ps.SAMPLES_PATH, "a", encoding="utf-8") as handle:
        handle.write("not json\n" + json.dumps(sample(NOW - 90000)) + "\n")
    loaded = ps.load_samples(now=NOW)
    assert [item["t"] for item in loaded] == [NOW - 10]


def test_missing_file_loads_nothing():
    assert ps.load_samples(now=NOW) == []


def test_file_is_trimmed_when_too_large(monkeypatch):
    monkeypatch.setattr(ps, "SAMPLES_MAX_BYTES", 2000)
    ps.append_samples([sample(NOW - i, (1, "a.exe", 1.0, 10.0)) for i in range(40)])
    with open(ps.SAMPLES_PATH, encoding="utf-8") as handle:
        assert len(handle.readlines()) == 20


def test_record_samples_stores_each_sample(monkeypatch):
    monkeypatch.setattr(ps, "take_sample", lambda: sample(NOW, (1, "a.exe", 1.0, 10.0)))
    sleeps = []
    taken = ps.record_samples(3, 5, sleep=sleeps.append)
    assert len(taken) == 3 and len(sleeps) == 2
    assert len(ps.load_samples(now=NOW)) == 3
    assert taken[0]["source"] == "dashboard"


def test_take_sample_keeps_top_users_and_skips_own_and_system_pids(monkeypatch):
    def proc(pid, name, cpu, mb):
        process = MagicMock()
        process.info = {"pid": pid, "name": name, "create_time": 100.0}
        process.cpu_percent.return_value = cpu
        process.memory_info.return_value = SimpleNamespace(rss=mb * 1024 * 1024, private=mb * 1024 * 1024)
        return process
    processes = [proc(4, "System", 50, 10), proc(500, "a.exe", 30, 100), proc(ps.os.getpid(), "py", 99, 9)]
    monkeypatch.setattr(ps.psutil, "process_iter", lambda attrs: processes)
    monkeypatch.setattr(ps.time, "sleep", lambda s: None)
    result = ps.take_sample()
    assert [row["pid"] for row in result["processes"]] == [500]
    assert result["processes"][0]["private_mb"] == 100.0


def test_analyze_only_reports_instances_that_are_still_alive(monkeypatch):
    ps.append_samples(leak_series())
    monkeypatch.setattr(ps, "instance_is_alive", lambda pid, ct: False)
    assert ps.analyze(now=NOW)["leaks"] == []
    monkeypatch.setattr(ps, "instance_is_alive", lambda pid, ct: True)
    report = ps.analyze(now=NOW)
    assert report["samples"] == 8 and len(report["leaks"]) == 1


def test_instance_alive_checks_start_time(monkeypatch):
    monkeypatch.setattr(ps.psutil, "Process", lambda pid: SimpleNamespace(create_time=lambda: 100.2))
    assert ps.instance_is_alive(5, 100.0) is True
    assert ps.instance_is_alive(5, 200.0) is False
    assert ps.instance_is_alive(5, None) is False
