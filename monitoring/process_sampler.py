"""Process sampler: repeated, read-only measurements of the busiest processes.

One snapshot cannot tell a memory leak from a big app, or a short CPU burst
from a runaway process. This module records small samples over time and
analyzes them with fixed Python rules (no AI):

- memory leak: the SAME process instance (PID + start time) keeps growing its
  private memory over at least ``LEAK_MIN_SPAN_MINUTES``, mostly step by step;
- persistent CPU spike: the same instance stays above
  ``CPU_SPIKE_MIN_PERCENT`` (of one core) in most samples for at least
  ``CPU_SPIKE_MIN_SECONDS``.

Samples are kept in ``logs/process_samples.jsonl`` (only names, PIDs, CPU and
memory numbers). Recording runs from the dashboard button, or in the
background with:

    python -m monitoring.process_sampler --minutes 30 --every 30
"""

import argparse
import json
import os
import statistics
import time

import psutil

import config

SAMPLES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "logs", "process_samples.jsonl")
SAMPLES_MAX_BYTES = 5 * 1024 * 1024
TOP_PER_METRIC = 15
CPU_INTERVAL_SECONDS = 1.0
_MB = 1024 * 1024


def _setting(name, default):
    value = getattr(config, name, default)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else default


def _protected():
    names = {name.lower() for name in getattr(config, "PROTECTED_PROCESSES", ())}
    return names | {"system idle process", "system", "registry", "memory compression"}


# ---- taking samples ----------------------------------------------------------------

def take_sample(cpu_interval=CPU_INTERVAL_SECONDS, top_n=TOP_PER_METRIC):
    """Measure every process over one short window; keep the top CPU and memory users."""
    primed = []
    for process in psutil.process_iter(["pid", "name", "create_time"]):
        try:
            process.cpu_percent(None)
            primed.append(process)
        except psutil.Error:
            continue
    time.sleep(cpu_interval)
    rows = []
    own_pid = os.getpid()
    for process in primed:
        info = process.info
        pid = info.get("pid")
        if not isinstance(pid, int) or pid <= 4 or pid == own_pid:
            continue
        try:
            cpu = process.cpu_percent(None)
            memory = process.memory_info()
        except psutil.Error:
            continue
        private = getattr(memory, "private", None)
        rows.append({"pid": pid, "name": info.get("name") or "", "ct": info.get("create_time"),
                     "cpu": round(cpu, 1), "rss_mb": round(memory.rss / _MB, 1),
                     "private_mb": round(private / _MB, 1) if private is not None else None})
    by_cpu = sorted(rows, key=lambda row: row["cpu"], reverse=True)[:top_n]
    by_memory = sorted(rows, key=lambda row: row["private_mb"] or row["rss_mb"], reverse=True)[:top_n]
    kept = {(row["pid"], row["ct"]): row for row in by_cpu + by_memory}
    return {"t": round(time.time(), 1), "cores": psutil.cpu_count() or 1,
            "interval": cpu_interval, "processes": list(kept.values())}


def append_samples(samples, path=None):
    """Append samples; when the file grows too large, keep only the newer half."""
    path = path or SAMPLES_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        for sample in samples:
            handle.write(json.dumps(sample, separators=(",", ":")) + "\n")
    if os.path.getsize(path) > SAMPLES_MAX_BYTES:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
        with open(path, "w", encoding="utf-8") as handle:
            handle.writelines(lines[len(lines) // 2:])


def record_samples(count=None, every_seconds=None, source="dashboard", path=None, sleep=time.sleep):
    """Take ``count`` samples about ``every_seconds`` apart and store each one."""
    count = int(count or _setting("PROCESS_SAMPLE_COUNT", 12))
    every = every_seconds or _setting("PROCESS_SAMPLE_INTERVAL_SECONDS", 5)
    taken = []
    for index in range(count):
        started = time.monotonic()
        sample = {**take_sample(), "source": source}
        append_samples([sample], path)
        taken.append(sample)
        if index < count - 1:
            sleep(max(0.0, every - (time.monotonic() - started)))
    return taken


def load_samples(path=None, max_age_hours=None, now=None):
    """Stored samples newer than the retention window, oldest first; bad lines are skipped."""
    path = path or SAMPLES_PATH
    now = time.time() if now is None else now
    oldest = now - _setting("PROCESS_SAMPLE_RETENTION_HOURS", 24) * 3600 if max_age_hours is None \
        else now - max_age_hours * 3600
    samples = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    sample = json.loads(line)
                except ValueError:
                    continue
                if isinstance(sample, dict) and isinstance(sample.get("t"), (int, float)) \
                        and sample["t"] >= oldest and isinstance(sample.get("processes"), list):
                    samples.append(sample)
    except OSError:
        return []
    samples.sort(key=lambda sample: sample["t"])
    return samples


# ---- analysis (pure functions) ---------------------------------------------------------

def series_by_instance(samples):
    """{(pid, create_time): {"name", "points": [(t, cpu, memory_mb)]}} per process instance."""
    series = {}
    for sample in samples:
        for row in sample.get("processes") or []:
            if not isinstance(row, dict) or not isinstance(row.get("pid"), int):
                continue
            memory = row.get("private_mb") if isinstance(row.get("private_mb"), (int, float)) \
                else row.get("rss_mb")
            if not isinstance(memory, (int, float)) or not isinstance(row.get("cpu"), (int, float)):
                continue
            key = (row["pid"], row.get("ct"))
            entry = series.setdefault(key, {"name": row.get("name") or "", "points": []})
            entry["points"].append((sample["t"], row["cpu"], memory))
    return series


def _slope_per_hour(points):
    """Least-squares memory growth in MB per hour."""
    times = [point[0] for point in points]
    values = [point[2] for point in points]
    mean_t, mean_v = statistics.fmean(times), statistics.fmean(values)
    spread = sum((t - mean_t) ** 2 for t in times)
    if spread <= 0:
        return 0.0
    slope = sum((t - mean_t) * (v - mean_v) for t, v in zip(times, values)) / spread
    return slope * 3600


def find_memory_leaks(samples, now=None):
    """Process instances whose private memory keeps rising (newest evidence first)."""
    now = time.time() if now is None else now
    min_samples = int(_setting("LEAK_MIN_SAMPLES", 6))
    min_span = _setting("LEAK_MIN_SPAN_MINUTES", 10) * 60
    min_growth = _setting("LEAK_MIN_GROWTH_MB", 200)
    min_percent = _setting("LEAK_MIN_GROWTH_PERCENT", 30)
    min_rise_share = _setting("LEAK_MIN_RISE_SHARE", 0.7)
    max_age = _setting("PROCESS_EVIDENCE_MAX_AGE_MINUTES", 15) * 60
    protected = _protected()
    leaks = []
    for (pid, create_time), entry in series_by_instance(samples).items():
        points = entry["points"]
        if entry["name"].lower() in protected or len(points) < min_samples:
            continue
        span = points[-1][0] - points[0][0]
        if span < min_span or now - points[-1][0] > max_age:
            continue
        first, last = points[0][2], points[-1][2]
        growth = last - first
        steps = [b[2] - a[2] for a, b in zip(points, points[1:])]
        # A step counts as "not falling" if it dropped by less than 2% (noise).
        rising = sum(1 for step, point in zip(steps, points) if step >= -0.02 * point[2])
        rise_share = rising / len(steps)
        slope = _slope_per_hour(points)
        if (growth >= min_growth and first > 0 and growth / first * 100 >= min_percent
                and rise_share >= min_rise_share and slope > 0):
            leaks.append({"pid": pid, "name": entry["name"], "create_time": create_time,
                          "first_mb": round(first, 1), "last_mb": round(last, 1),
                          "growth_mb": round(growth, 1), "growth_mb_per_hour": round(slope, 1),
                          "span_minutes": round(span / 60, 1), "samples": len(points),
                          "rise_share": round(rise_share, 2), "last_seen": points[-1][0]})
    leaks.sort(key=lambda leak: leak["growth_mb"], reverse=True)
    return leaks


def find_cpu_spikes(samples, now=None):
    """Process instances that stayed CPU-heavy across recent samples."""
    now = time.time() if now is None else now
    threshold = _setting("CPU_SPIKE_MIN_PERCENT", 50)
    min_seconds = _setting("CPU_SPIKE_MIN_SECONDS", 60)
    min_share = _setting("CPU_SPIKE_MIN_SHARE", 0.8)
    window = _setting("CPU_SPIKE_WINDOW_MINUTES", 10) * 60
    max_age = _setting("PROCESS_EVIDENCE_MAX_AGE_MINUTES", 15) * 60
    protected = _protected()
    recent = [sample for sample in samples if now - sample["t"] <= window]
    sample_times = [sample["t"] for sample in recent]
    spikes = []
    for (pid, create_time), entry in series_by_instance(recent).items():
        points = entry["points"]
        if entry["name"].lower() in protected or len(points) < 4:
            continue
        if now - points[-1][0] > max_age:
            continue
        # Samples in which this process was not among the top users count as "not high".
        considered = [t for t in sample_times if points[0][0] <= t <= points[-1][0]]
        high = [point for point in points if point[1] >= threshold]
        span = points[-1][0] - points[0][0]
        share = len(high) / max(len(considered), len(points))
        if span >= min_seconds and share >= min_share:
            cpus = [point[1] for point in points]
            spikes.append({"pid": pid, "name": entry["name"], "create_time": create_time,
                           "average_cpu": round(statistics.fmean(cpus), 1), "max_cpu": max(cpus),
                           "high_share": round(share, 2), "span_seconds": round(span),
                           "samples": len(points), "last_seen": points[-1][0]})
    spikes.sort(key=lambda spike: spike["average_cpu"], reverse=True)
    return spikes


def instance_is_alive(pid, create_time):
    """True only if this exact PID still belongs to the same process instance."""
    try:
        actual = psutil.Process(pid).create_time()
    except (psutil.Error, ValueError, OverflowError):
        return False
    return isinstance(create_time, (int, float)) and abs(actual - create_time) < 1


def analyze(path=None, now=None):
    """Read-only summary for the dashboard: stored evidence + live instance check."""
    samples = load_samples(path, now=now)
    leaks = [leak for leak in find_memory_leaks(samples, now) if
             instance_is_alive(leak["pid"], leak["create_time"])]
    spikes = [spike for spike in find_cpu_spikes(samples, now) if
              instance_is_alive(spike["pid"], spike["create_time"])]
    return {"samples": len(samples),
            "first_sample": samples[0]["t"] if samples else None,
            "last_sample": samples[-1]["t"] if samples else None,
            "leaks": leaks, "spikes": spikes}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Record read-only process samples for AutoHeal.")
    parser.add_argument("--minutes", type=float, default=30, help="how long to record")
    parser.add_argument("--every", type=float, default=30, help="seconds between samples")
    args = parser.parse_args(argv)
    count = max(1, int(args.minutes * 60 // max(args.every, 2)))
    print(f"Recording {count} samples every {args.every:g} s into {SAMPLES_PATH} (read-only). Ctrl+C stops.")
    try:
        record_samples(count, args.every, source="cli")
    except KeyboardInterrupt:
        print("Stopped.")
    report = analyze()
    print(f"Samples stored: {report['samples']} · possible leaks: {len(report['leaks'])} · "
          f"persistent CPU spikes: {len(report['spikes'])}")


if __name__ == "__main__":
    main()
