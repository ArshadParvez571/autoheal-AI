"""Interactive, read-only-by-default AutoHeal control center."""
from __future__ import annotations

import json
import logging
import os
import csv
import io
import threading
import time
import uuid
from datetime import datetime

import psutil
import streamlit as st
from dashboard.analysis import (
    analyze_general as build_general_analysis,
    analyze_subsystem as build_subsystem_analysis,
    agent_investigation_envelope,
    investigate,
)
from dashboard.healing_results import render_cpu_result, render_ram_result, render_network_result
from dashboard.healing_history import build_healing_history_explanation
from dashboard.presentation import investigation_status
from dashboard.os_repairs import (
    assign_os_proposals,
    build_unified_issue_register,
    collect_os_repair_scan,
    explain_os_issue,
    get_or_run_os_ai_investigation,
    collect_os_finding_investigations,
    prepare_os_ai_approval,
    stage_os_ai_approval,
    execute_staged_os_ai_repair,
    os_ai_cache_key,
    os_ai_presentation,
    os_scan_generation,
    prune_os_ai_cache,
    summarize_unified_issues,
    os_finding_render_identity,
    os_repair_action_label,
    os_repair_button_keys,
)
from diagnosis.network_diagnosis import diagnose_network
from diagnosis.ai_diagnosis import diagnose_unified_issues

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "system_history.json")
_REPAIR_LOCK = threading.Lock()
_REPAIR_LOGGER = logging.getLogger("autoheal.repair")
_REPAIR_LOGGER.setLevel(logging.INFO)

DASHBOARD_PAGES = (
    ("Overview", "⌂", "COMMAND CENTER"),
    ("System Monitoring", "◉", "MONITORING"),
    ("Process Manager", "▤", "MONITORING"),
    ("Network Center", "⌁", "MONITORING"),
    ("AI Operations", "✦", "AI & HEALING"),
    ("OS Repairs", "⚙", "AI & HEALING"),
    ("History & Logs", "◷", "AUDIT"),
    ("Settings", "⚙", "CONFIGURATION"),
)


def set_active_dashboard_page(page):
    """Navigate between dashboard views without changing application state."""
    if page in {item[0] for item in DASHBOARD_PAGES}:
        st.session_state.active_dashboard_page = page

st.set_page_config(page_title="AutoHeal AI | Control Center", page_icon="🖥️", layout="wide")
st.markdown("""
<style>
:root {
  color-scheme: dark;
  --ah-bg: #080f1b;
  --ah-panel: #101b2b;
  --ah-panel-raised: #142238;
  --ah-border: #26374e;
  --ah-text: #e7eef8;
  --ah-muted: #98abc2;
  --ah-cyan: #58c7e8;
  --ah-blue: #5794ed;
  --ah-green: #42c79a;
  --ah-amber: #e8ad52;
  --ah-red: #ed727c;
}
html, body, [class*="css"] { font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
.stApp { background: radial-gradient(ellipse at 14% -8%, #182943 0%, #0c1625 39%, var(--ah-bg) 78%); color: var(--ah-text); }
[data-testid="stHeader"] { background: rgba(8,15,27,.78); backdrop-filter: blur(12px); }
[data-testid="stMainBlockContainer"] { max-width: 1580px; padding-top: 2rem; padding-bottom: 3rem; }
h1, h2, h3, h4 { color: #f1f6fc; letter-spacing: -.025em; }
h1 { font-size: clamp(2rem, 3vw, 2.65rem); font-weight: 740; }
h2, h3 { margin-top: 1.3rem; }
p, [data-testid="stCaptionContainer"] { color: var(--ah-muted); }
[data-testid="stMetric"] { min-height: 112px; background: linear-gradient(145deg, rgba(21,35,55,.97), rgba(13,24,39,.98)); border: 1px solid var(--ah-border); padding: 18px 20px; border-radius: 16px; box-shadow: 0 8px 24px rgba(0,0,0,.14); }
[data-testid="stMetricLabel"] { color: #a9bad0; font-size: .86rem; font-weight: 620; }
[data-testid="stMetricValue"] { color: #f2f7fd; font-size: clamp(1.5rem, 2vw, 2.1rem); font-weight: 740; letter-spacing: -.035em; }
[data-testid="stMetricDelta"] { font-size: .82rem; }
[data-testid="stTabs"] [role="tablist"] { gap: .35rem; border-bottom: 1px solid #283950; }
[data-testid="stTabs"] button[role="tab"] { color: #a4b5ca; font-weight: 650; border-radius: 10px 10px 0 0; padding: .68rem 1rem; transition: color .16s ease, background .16s ease; }
[data-testid="stTabs"] button[role="tab"]:hover { color: #eff7ff; background: rgba(88,199,232,.08); }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color: var(--ah-cyan); border-bottom-color: var(--ah-cyan); }
[data-testid="stTab"] { padding-top: 1.25rem; }
[data-testid="stVerticalBlockBorderWrapper"] { background: linear-gradient(150deg, rgba(17,29,46,.84), rgba(12,22,36,.92)); border-color: var(--ah-border) !important; border-radius: 16px !important; box-shadow: 0 8px 24px rgba(0,0,0,.12); }
div[data-testid="stAlert"] { border-radius: 12px; border-width: 1px; }
div[data-testid="stDataFrame"], div[data-testid="stTable"] { border: 1px solid var(--ah-border); border-radius: 12px; overflow: hidden; background: #0d1726; }
[data-testid="stCodeBlock"] { border: 1px solid #2b3d55; border-radius: 12px; }
[data-testid="stExpander"] { background: rgba(16,27,43,.58); border: 1px solid #26374e; border-radius: 13px; }
section[data-testid="stSidebar"] { background: linear-gradient(180deg, #0c1727, #09121f); border-right: 1px solid #22344b; }
section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h3 { color: #dce9f8; font-size: 1rem; letter-spacing: .04em; text-transform: uppercase; }
section[data-testid="stSidebar"] [data-testid="stButton"] button { border-color: #35516d; background: #13243a; color: #dcecfb; }
section[data-testid="stSidebar"] [data-testid="stButton"] button:hover { border-color: var(--ah-cyan); color: white; }
[data-testid="stButton"] button { min-height: 2.55rem; border-radius: 10px; font-weight: 650; transition: transform .14s ease, border-color .14s ease, background .14s ease; }
[data-testid="stButton"] button:hover { transform: translateY(-1px); border-color: #5e86aa; }
[data-testid="stButton"] button:focus-visible { outline: 2px solid var(--ah-cyan); outline-offset: 2px; }
[data-testid="stButton"] button[kind="primary"] { background: linear-gradient(135deg, #187da4, #2568bd); border-color: #398fc0; color: #f7fcff; }
[data-testid="stButton"] button[kind="primary"]:hover { background: linear-gradient(135deg, #2096bc, #347bd1); border-color: #75c8e8; }
[class*="st-key-investigate_os_"] button { color: #8ce1f4; background: rgba(25,109,137,.12); border: 1px solid #28708a; }
[class*="st-key-investigate_os_"] button:hover { background: rgba(25,139,169,.24); border-color: var(--ah-cyan); }
[class*="st-key-approve_os_ai_"] button { background: linear-gradient(135deg, #176d56, #168064); border-color: #2a9b79; }
[class*="st-key-approve_os_ai_"] button:hover { background: linear-gradient(135deg, #1e896b, #1b9a78); border-color: #65d9b2; }
[class*="st-key-execute_os_ai_"] button { background: linear-gradient(135deg, #176c9b, #2657a2); border-color: #3a83c4; }
[class*="st-key-execute_os_ai_"] button:hover { background: linear-gradient(135deg, #2188b7, #326cc0); border-color: #73c4ed; }
[class*="st-key-nav_item_"] button { width: 100%; justify-content: flex-start; text-align: left; border-color: transparent; background: transparent; color: #a8bad0; }
[class*="st-key-nav_item_"] button:hover { background: rgba(88,199,232,.08); border-color: #284a63; color: #f1f8ff; }
[class*="st-key-nav_item_overview_active"] button,
[class*="st-key-nav_item_system_monitoring_active"] button,
[class*="st-key-nav_item_process_manager_active"] button,
[class*="st-key-nav_item_network_center_active"] button,
[class*="st-key-nav_item_ai_operations_active"] button,
[class*="st-key-nav_item_os_repairs_active"] button,
[class*="st-key-nav_item_history_logs_active"] button,
[class*="st-key-nav_item_settings_active"] button { color: #82dcf1; background: linear-gradient(90deg, rgba(34,128,159,.24), rgba(28,85,124,.12)); border-color: #28617a; }
@media (max-width: 900px) {
  [data-testid="stMainBlockContainer"] { padding: 1.25rem 1.2rem 2rem; }
  [data-testid="stMetric"] { min-height: 96px; padding: 14px; }
  [data-testid="stTabs"] button[role="tab"] { padding: .6rem .65rem; }
}
@media (max-width: 600px) {
  [data-testid="stMainBlockContainer"] { padding: 1rem .8rem 1.5rem; }
  [data-testid="stMetric"] { min-height: 86px; padding: 11px; }
}
</style>
""", unsafe_allow_html=True)


def read_history():
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def build_history_csv(rows):
    """Serialize filtered history summaries without changing stored records."""
    fieldnames = ["timestamp", "category", "issue", "action", "status", "verification"]
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows or [])
    return output.getvalue()


def collect_snapshot():
    from monitoring.network_monitor import check_network
    from detection.issue_detector import detect_issues

    errors = []
    try:
        cpu = psutil.cpu_percent(interval=0.35)
    except Exception as error:
        cpu = None
        errors.append(f"CPU metric unavailable ({type(error).__name__})")
    try:
        memory = psutil.virtual_memory()
        ram = memory.percent
        ram_available = memory.available / (1024 ** 3)
    except Exception as error:
        memory = None
        ram = ram_available = None
        errors.append(f"RAM metric unavailable ({type(error).__name__})")
    disk_path = os.environ.get("SYSTEMDRIVE", "C:") + "\\"
    try:
        disk = psutil.disk_usage(disk_path)
    except (OSError, ValueError):
        disk_path = os.path.abspath(os.sep)
        try:
            disk = psutil.disk_usage(disk_path)
        except Exception as error:
            disk = None
            errors.append(f"Disk metric unavailable ({type(error).__name__})")
    except Exception as error:
        disk = None
        errors.append(f"Disk metric unavailable ({type(error).__name__})")
    try:
        network = check_network()
    except Exception as error:
        network = {"problems": [f"Network check unavailable ({type(error).__name__})"],
                   "internet_reachable": None, "dns_working": None,
                   "latency_ms": None, "packet_loss_pct": None,
                   "active_adapters": [], "adapter_states": [], "dns_configuration": None}
    try:
        # The existing detector accepts numeric values. Missing metrics are
        # temporarily neutralized here and removed from its result below, so
        # unavailable data can never be presented as a healthy measurement.
        issues = detect_issues(cpu if cpu is not None else 0,
                               ram if ram is not None else 0,
                               disk.percent if disk is not None else 0,
                               network)
        if cpu is None:
            issues = [issue for issue in issues if issue != "High CPU Usage"]
        if ram is None:
            issues = [issue for issue in issues if issue != "High RAM Usage"]
        if disk is None:
            issues = [issue for issue in issues if issue != "Low Disk Space"]
    except Exception as error:
        issues = []
        errors.append(f"Issue detection unavailable ({type(error).__name__})")
    snapshot = {
        "cpu": cpu, "ram": ram, "ram_available_gb": ram_available,
        "disk": disk.percent if disk is not None else None,
        "disk_total_gb": disk.total / (1024 ** 3) if disk is not None else None,
        "disk_used_gb": disk.used / (1024 ** 3) if disk is not None else None,
        "disk_free_gb": disk.free / (1024 ** 3) if disk is not None else None,
        "disk_path": disk_path, "network": network, "issues": issues,
        "errors": errors,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "monotonic_collected_at": time.monotonic(),
    }
    try:
        from monitoring.os_monitoring import get_os_info
        snapshot["os_health"] = get_os_info() or {}
    except Exception as error:
        snapshot["os_health"] = {"error": f"OS health unavailable ({type(error).__name__})"}
    try:
        from monitoring.os_services import get_windows_services_status
        snapshot["service_health"] = get_windows_services_status() or {}
    except Exception as error:
        snapshot["service_health"] = {"errors": [f"Service health unavailable ({type(error).__name__})"]}
    snapshot["health_report"] = {"os": snapshot["os_health"],
                                  "services": snapshot["service_health"]}
    return snapshot


def recent_os_scan_inputs(snapshot, *, max_age_seconds=15):
    """Reuse startup dashboard reads only while they are still very recent."""
    if not isinstance(snapshot, dict):
        return None
    collected = snapshot.get("monotonic_collected_at")
    if not isinstance(collected, (int, float)):
        return None
    age = time.monotonic() - collected
    if age < 0 or age > max_age_seconds:
        return None
    return {
        "resources": {key: snapshot.get(key) for key in ("cpu", "ram", "disk")},
        "network": snapshot.get("network") if isinstance(snapshot.get("network"), dict) else {},
        "os": snapshot.get("os_health") if isinstance(snapshot.get("os_health"), dict) else {},
        "services": snapshot.get("service_health") if isinstance(snapshot.get("service_health"), dict) else {},
        "errors": snapshot.get("errors") or [],
    }


def run_dashboard_system_scan():
    """Refresh measurements and run the existing OS scan on explicit request."""
    fresh_snapshot = collect_snapshot()
    fresh_scan = collect_os_repair_scan(
        precollected=recent_os_scan_inputs(fresh_snapshot),
    )
    st.session_state.snapshot = fresh_snapshot
    st.session_state.os_repair_scan = fresh_scan
    cache = st.session_state.get("os_ai_investigation_cache") or {}
    st.session_state.os_ai_investigation_cache = prune_os_ai_cache(
        cache, fresh_scan, fresh_scan.get("issues") or [],
    )
    st.session_state.pop("unified_ai_diagnosis", None)
    return fresh_scan


def analyze(subsystem):
    snapshot = collect_snapshot()
    state = build_subsystem_analysis(snapshot, subsystem)
    st.session_state.analysis = state
    return state


def analyze_general():
    snapshot = collect_snapshot()
    state = build_general_analysis(snapshot)
    st.session_state.analysis = state
    return state


def metric(label, value, help_text=None):
    st.metric(label, value, help=help_text)


def display_number(value, suffix="%", digits=1):
    try:
        return f"{float(value):.{digits}f}{suffix}"
    except (TypeError, ValueError):
        return "Unavailable"


def network_state_style(value):
    """Map a measured network boolean to a clear, non-inferential UI state."""
    return "success" if value is True else "error" if value is False else "warning"


def show_processes(data, key):
    if isinstance(data, list) and data:
        st.dataframe(data[:8], width="stretch", hide_index=True)
    else:
        st.info("No process investigation data available. Analyze this subsystem to collect it.")


def render_diagnosis(result):
    st.markdown("#### AI diagnosis and recommendation")
    st.write(result["diagnosis"])
    if result.get("investigations"):
        with st.expander("Investigation evidence", expanded=False):
            for item in result["investigations"]:
                if not isinstance(item, dict):
                    continue
                st.markdown(f"**{str(item.get('tool') or 'Investigation').replace('_', ' ').title()}**")
                inner = item.get("result") or {}
                if isinstance(inner, dict) and inner.get("status"):
                    st.write("Status:", inner.get("status"))
                    payload = inner.get("result")
                    if isinstance(payload, list) and payload and all(isinstance(row, dict) for row in payload):
                        st.dataframe(payload[:8], width="stretch", hide_index=True)
                    elif isinstance(payload, dict):
                        summary = {str(key).replace("_", " ").capitalize(): value
                                   for key, value in list(payload.items())[:10]
                                   if isinstance(value, (str, int, float, bool)) or value is None}
                        st.dataframe([summary], width="stretch", hide_index=True)
                    elif payload is not None:
                        st.write(str(payload)[:800])
    if result.get("analysis_error_traceback"):
        with st.expander("Analysis error details (full traceback)"):
            st.code(result["analysis_error_traceback"], language="text")


def render_network_diagnosis(network, events):
    diagnosis = diagnose_network(network, events)
    for item in diagnosis["diagnoses"]:
        st.write(f"**{item['status']}** — {item['explanation']}")
    history = diagnosis.get("wifi_event_history") or []
    if history:
        with st.expander(f"Related Wi-Fi event history ({diagnosis['wifi_event_count']})"):
            for item in history[:8]:
                st.write(f"**{item['source']} · Event {item['event_id']} · {item['occurrences']} occurrence(s)**")
                st.caption(f"Latest: {item.get('latest_timestamp') or 'Unavailable'}. {item['classification']} {item['adapter_correlation']}")
                message = (item.get("records") or [{}])[-1].get("message")
                if message:
                    st.write("Event summary:", " ".join(str(message).split())[:500])
    elif events:
        st.caption("No relevant WLAN-AutoConfig or Realtek events were found in the available event history.")
    st.caption("Repairability is validated against a fresh scan. AutoHeal offers only allowlisted actions through exact approval; unsupported conditions remain for manual review.")


def render_analysis(result):
    render_diagnosis(result)
    subsystem = result.get("subsystem")
    evidence = result.get("evidence") or {}
    if subsystem == "CPU":
        st.markdown("#### Top CPU-consuming processes")
        show_processes(evidence.get("top_cpu_processes"), "CPU")
        st.markdown("#### Priority reduction eligibility")
        candidate = evidence.get("eligible_priority_target")
        if candidate:
            st.dataframe([candidate], width="stretch", hide_index=True)
        else:
            st.info("No process was validated for priority reduction.")
    elif subsystem == "RAM":
        st.markdown("#### Top memory-consuming applications")
        show_processes(evidence.get("top_memory_applications"), "RAM")
        st.markdown("#### Approved repair candidates")
        show_processes(evidence.get("approved_app_candidates"), "RAM approved candidates")
    elif subsystem == "Disk":
        st.markdown("#### Disk measurements")
        st.dataframe([evidence.get("metrics", {})], width="stretch", hide_index=True)
        st.markdown("#### Temporary cleanup preview")
        preview = evidence.get("investigation") or {}
        st.write(f"Eligible files: {preview.get('file_count', 'Unavailable')} · Estimated space: {preview.get('potential_space_mb', 'Unavailable')} MB")
        if preview.get("errors"):
            st.caption("Preview limitations: " + "; ".join(map(str, preview["errors"])))
        st.info("This preview is read-only. Any cleanup proposal requires explicit approval and uses the existing eligible temporary-file cleanup implementation.")
    elif subsystem == "Network":
        st.markdown("#### Network diagnosis")
        render_network_diagnosis(evidence.get("network") or {}, [])
    elif subsystem == "General":
        with st.expander("Overall system evidence", expanded=False):
            metrics = evidence.get("metrics") or {}
            st.dataframe([{"CPU": metrics.get("cpu"), "RAM": metrics.get("ram"),
                           "Disk": metrics.get("disk"),
                           "Active findings": len(result.get("issues") or [])}],
                         width="stretch", hide_index=True)


def render_unified_issue_register(st, issues, diagnosis=None):
    """Compact normalized view of current, historical and unknown findings."""
    issues = [item for item in (issues or []) if isinstance(item, dict)]
    finding_labels = {
        "repairable_active": "Repairable active issue",
        "manual_recovery": "Manual recovery required",
        "active": "Active issue",
        "historical": "Historical finding",
        "informational": "Informational finding",
        "monitoring_limitation": "Monitoring limitation",
    }
    if issues:
        st.dataframe([{
            "Component": item.get("affected_component"), "Category": item.get("category"),
            "Status": item.get("current_status"), "Severity": item.get("severity"),
            "Classification": finding_labels.get(item.get("finding_bucket"), item.get("classification")),
            "Repairability": item.get("repairability"),
            "Action / next step": item.get("recommended_action"),
            "Repairability reason": item.get("repairability_reason"),
            "Approval": item.get("approval_requirements", {}).get("status"),
            "Execution": item.get("execution_status"), "Verification": item.get("verification_result"),
        } for item in issues], width="stretch", hide_index=True)
        for item in issues:
            label = finding_labels.get(item.get("finding_bucket"), item.get("classification"))
            with st.expander(f"{item.get('category')} · {item.get('affected_component')} · {label}"):
                st.write("Diagnosis:", item.get("diagnosis"))
                evidence = item.get("supporting_evidence") or {}
                simple_evidence = {str(key).replace("_", " ").capitalize(): value
                                   for key, value in evidence.items()
                                   if key in {"status", "timestamp", "event_ids", "error_code", "update_id", "instance_id", "device_class", "severity"}}
                if simple_evidence:
                    st.dataframe([simple_evidence], width="stretch", hide_index=True)
                st.write("Recommended next step:", item.get("recommended_action"))
                st.write("Why this repairability status:", item.get("repairability_reason"))
                execution = item.get("execution") or {}
                st.write("Action attempted:", execution.get("action_attempted"))
                st.write("Command/action succeeded:", execution.get("command_succeeded")
                         if execution.get("command_succeeded") is not None else "Not recorded")
                st.write("Problem resolved:", execution.get("problem_resolved")
                         if execution.get("problem_resolved") is not None else "Not established")
                st.write("Approval:", item.get("approval_requirements", {}).get("status"))
                st.write("Execution:", item.get("execution_status"))
                st.write("Verification:", item.get("verification_result"))
                st.write("Outcome:", item.get("final_outcome"))
    else:
        st.info("No issue findings were returned. Monitoring limitations are shown separately; missing information is not considered healthy.")
    if not isinstance(diagnosis, dict):
        return
    if diagnosis.get("status") != "completed":
        st.caption(diagnosis.get("error") or "AI explanation is unavailable.")
        return
    explanation_by_id = {item["issue_id"]: item for item in diagnosis.get("items", [])}
    for item in issues:
        ai_item = explanation_by_id.get(item.get("issue_id"))
        if not ai_item:
            continue
        with st.expander(f"AI explanation · {item.get('affected_component')}"):
            st.write(ai_item["explanation"])
            st.caption(f"Priority: {ai_item['priority']} · AI confidence: {ai_item['confidence']}")
            if ai_item.get("possible_causes"):
                st.write("Possible causes: " + "; ".join(ai_item["possible_causes"]))


def render_os_finding(issue, proposal=None, *, render_id=None):
    """Render one compact OS issue card with optional explicit AI explanation."""
    proposal = proposal or None
    category = issue.get("category") or "Windows"
    target = issue.get("target") or "Windows"
    # The render identity scopes Streamlit state only; explain_os_issue below
    # always receives the original issue record unchanged.
    render_identity = os_finding_render_identity(issue, render_id)
    chat_key = f"os_issue_chat_{render_identity}"
    attempted = bool(
        proposal and proposal.get("proposal_id") in
        st.session_state.get("executed_repair_ids", set())
    )
    last = st.session_state.get("last_repair") or {}
    last_outcome = last.get("outcome") or {}
    last_matches = bool(proposal and last.get("proposal_id") == proposal.get("proposal_id"))

    os_scan = st.session_state.get("os_repair_scan") or {}
    ai_cache = st.session_state.setdefault("os_ai_investigation_cache", {})
    if not isinstance(ai_cache, dict):
        ai_cache = {}
        st.session_state["os_ai_investigation_cache"] = ai_cache
    cache_key = os_ai_cache_key(os_scan, issue, proposal)
    if st.button("Ask AI to Investigate", key=f"investigate_os_{render_identity}"):
        with st.spinner("Investigating this finding with read-only evidence…"):
            result = get_or_run_os_ai_investigation(
                ai_cache, os_scan, issue, proposal, requested=True,
            )
        st.session_state["os_ai_investigation_cache"] = ai_cache
    ai_result = ai_cache.get(cache_key)

    if ai_result:
        view = os_ai_presentation(ai_result)
        decision = view["decision"]
        with st.container(border=True):
            st.markdown("**AI investigation**")
            st.write(view["diagnosis"])
            st.caption(f"Confidence: {view['confidence']}")
            evidence = view["supporting_evidence"]
            if evidence:
                st.markdown("**Supporting evidence**")
                for item in evidence:
                    value = json.dumps(item.get("value"), ensure_ascii=False, default=str)
                    st.caption(f"{item.get('tool')} · {item.get('path')}")
                    st.code(value[:1200], language="json")
            else:
                st.caption("No validated investigation references were returned; the finding remains subject to manual review.")
            if view["possible_causes"]:
                st.markdown("**Possible causes**")
                for cause in view["possible_causes"]:
                    st.write(f"• {cause}")
            if view["unknowns"]:
                st.markdown("**Unknowns**")
                for unknown in view["unknowns"]:
                    st.write(f"• {unknown}")
            action = decision.get("selected_action")
            if view["recommended_action"]:
                st.markdown("**Recommended existing repair action**")
                st.write(view["recommended_action"])
                st.write(view["reason"])
                st.info("Recommendation only. No repair was run; use the existing exact-approval workflow if you choose to proceed.")
            elif action == "no_action":
                st.info(decision.get("reason") or "The validated recommendation is that no repair is needed.")
            if (action == "manual_review"
                    or (decision.get("manual_review") or {}).get("required")):
                review = (decision.get("manual_review") or {}).get("recommendation")
                st.warning(review or view["reason"] or "Manual review is recommended.")

            approval_ready = bool(
                proposal
                and action not in {None, "manual_review", "no_action"}
                and decision.get("repair_required") is True
                and (decision.get("manual_review") or {}).get("required") is False
                and decision.get("issue_id")
            )
            pending_approvals = st.session_state.setdefault("pending_os_ai_approvals", {})
            current_proposal_id = (proposal or {}).get("proposal_id")
            current_ai_scan_generation = os_scan_generation(os_scan)
            matching_approval = next((entry for entry in pending_approvals.values()
                                      if isinstance(entry, dict)
                                      and entry.get("binding", {}).get("issue_id") == decision.get("issue_id")
                                      and entry.get("binding", {}).get("proposal_id") == current_proposal_id
                                      and (entry.get("status") == "approved_pending_execution"
                                           or entry.get("binding", {}).get("scan_generation") == current_ai_scan_generation)), None)
            matching_pending = (matching_approval if matching_approval and
                                matching_approval.get("status") == "approved_pending_execution" else None)
            if matching_pending:
                st.success("Approved · pending execution. Approval and repair execution are separate steps.")
                expires_at = matching_pending.get("expires_at")
                if isinstance(expires_at, (int, float)):
                    st.caption(
                        "This approval is session-only and expires at "
                        + datetime.fromtimestamp(expires_at).strftime("%Y-%m-%d %H:%M:%S")
                        + ". Closing the session invalidates it."
                    )
                binding_id = matching_pending.get("binding", {}).get("binding_id")
                if st.button("Execute Approved Repair", key=f"execute_os_ai_{render_identity}", type="primary"):
                    if not _REPAIR_LOCK.acquire(blocking=False):
                        st.warning("Another repair is in progress. Wait for it to finish.")
                    else:
                        try:
                            with st.spinner("Rechecking fresh OS state, approval and repair safety…"):
                                execution_record = execute_staged_os_ai_repair(
                                    pending_approvals, binding_id,
                                    matching_pending.get("one_use_token"),
                                    executed_ids=st.session_state.setdefault("executed_repair_ids", set()),
                                )
                            updated_os_scan = execution_record.pop("updated_scan", None)
                            if (isinstance(updated_os_scan, dict)
                                    and ("issues" in updated_os_scan or "report" in updated_os_scan)):
                                st.session_state["os_repair_scan"] = updated_os_scan
                                current_findings = updated_os_scan.get("issues") or []
                                ai_cache = st.session_state.get("os_ai_investigation_cache") or {}
                                st.session_state["os_ai_investigation_cache"] = prune_os_ai_cache(
                                    ai_cache, updated_os_scan, current_findings,
                                )
                            execution_record.update({
                                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "subsystem": "OS",
                                "proposal_id": matching_pending.get("binding", {}).get("proposal_id"),
                                "approval_binding_id": binding_id,
                                "approval_status": matching_pending.get("status", "approved_pending_execution"),
                                "issue": execution_record.get("issue") or issue.get("issue"),
                                "action": execution_record.get("action") or decision.get("selected_action"),
                                "target": execution_record.get("target") or decision.get("target"),
                            })
                            matching_pending["execution_result"] = execution_record
                            history = st.session_state.setdefault("os_ai_execution_history", [])
                            history.append(execution_record)
                            st.session_state.last_repair = {
                                **execution_record,
                                "issue": execution_record.get("issue") or issue.get("issue"),
                                "action": execution_record.get("action") or decision.get("selected_action"),
                                "outcome": execution_record.get("execution_result") or execution_record,
                            }
                            try:
                                from logs.system_logs import save_system_log
                                save_system_log(
                                    None, None, None, [issue], "AI-approved OS repair",
                                    [{"issue": execution_record.get("issue") or issue.get("issue"),
                                      "action": execution_record.get("action") or decision.get("selected_action"),
                                      "status": execution_record.get("status"),
                                      "reason": execution_record.get("reason"),
                                      "execution_attempted": execution_record.get("execution_attempted"),
                                      "verification_result": execution_record.get("verification_result"),
                                      "before_state": execution_record.get("before_state"),
                                      "after_state": execution_record.get("after_state"),
                                      "approval_status": execution_record.get("approval_status")}],
                                    {"os_ai_execution": execution_record},
                                )
                            except Exception as log_error:
                                st.warning(f"The result is shown here, but history could not be saved ({type(log_error).__name__}).")
                        except Exception as error:
                            st.error(f"Approved repair flow stopped safely ({type(error).__name__}).")
                        finally:
                            _REPAIR_LOCK.release()
                        st.rerun()
            elif matching_approval:
                completed_record = matching_approval.get("execution_result") or {}
                if completed_record:
                    st.info(
                        f"This approval was already processed: {completed_record.get('status', matching_approval.get('status'))}."
                    )
                else:
                    st.warning(f"This approval cannot execute again ({matching_approval.get('status', 'closed')}).")
            elif approval_ready:
                if st.button("Approve Repair", key=f"approve_os_ai_{render_identity}", type="primary"):
                    try:
                        # Approval always starts from a fresh read-only scan and fresh tool evidence.
                        from agent.agent_controller import _os_finding_id as agent_os_finding_id
                        fresh_scan = collect_os_repair_scan()
                        fresh_issues = fresh_scan.get("issues") or []
                        fresh_finding = next((item for item in fresh_issues
                                              if agent_os_finding_id(item) == decision.get("issue_id")), None)
                        fresh_proposal = next((item for item in fresh_scan.get("proposals", [])
                                               if item.get("proposal_id") == proposal.get("proposal_id")), None)
                        fresh_investigations = (
                            collect_os_finding_investigations(fresh_scan, fresh_finding, fresh_proposal)
                            if fresh_finding and fresh_proposal else []
                        )
                        prepared = prepare_os_ai_approval(
                            fresh_scan, decision, fresh_investigations,
                            decision.get("issue_id"), proposal.get("proposal_id"),
                        )
                        if prepared.get("status") != "ready":
                            st.session_state["os_ai_approval_notice"] = prepared.get("reason", "Approval validation failed.")
                        else:
                            staged = stage_os_ai_approval(pending_approvals, prepared)
                            st.session_state["os_ai_approval_notice"] = (
                                "Approved · pending execution in a later stage. No repair has been run."
                                if staged.get("status") == "staged" else staged.get("reason")
                            )
                    except Exception as error:
                        st.session_state["os_ai_approval_notice"] = (
                            f"Approval could not be staged safely ({type(error).__name__}). Review the finding manually."
                        )
                    st.rerun()
            notice = st.session_state.pop("os_ai_approval_notice", None)
            if notice:
                st.info(notice)

    if st.button("Ask AI / Explain This Issue", key=f"ask_os_{render_identity}"):
        chat = {"messages": [], "open": True}
        chat["messages"].append({
            "role": "assistant",
            "content": explain_os_issue(
                issue, proposal,
                question="Explain what this issue means, what is confirmed, what might have caused it, its likely impact, and safe next steps.",
            ),
        })
        st.session_state[chat_key] = chat

    with st.container(border=True, key=f"os_finding_card_{render_identity}"):
        st.markdown(f"#### {target}")
        st.caption(category)
        st.write(issue.get("issue") or "Finding reported by Windows monitoring.")
        status_parts = [f"Current status: {issue.get('status') or 'Unavailable'}"]
        if issue.get("severity"):
            status_parts.append(f"Severity: {issue['severity']}")
        st.caption(" · ".join(status_parts))

        with st.expander("Issue details", expanded=False):
            if issue.get("ai_diagnosis"):
                st.markdown("**AI diagnosis**")
                st.write(issue["ai_diagnosis"])
            else:
                st.markdown("**AI diagnosis:** Not available for this scan")
            if issue.get("rule_based_explanation"):
                st.markdown("**Rule-based monitoring information**")
                st.write(issue["rule_based_explanation"])
            if category == "Device":
                device_info = issue.get("device_diagnosis") or {}
                st.markdown("**Device and driver diagnosis**")
                st.write(f"Hardware vendor: {device_info.get('hardware_vendor') or 'Not identified'}")
                st.write(f"Device model: {device_info.get('device_model') or target}")
                st.write(f"Device class: {issue.get('device_class') or 'Not reported by Windows'}")
                st.write(f"Problem code: {device_info.get('problem_code', issue.get('error_code', 'Unavailable'))}")
                st.write(f"Driver status: {device_info.get('driver_summary') or 'Details unavailable'}")
                st.write(f"Repairability: {issue.get('repairability') or device_info.get('repairability') or 'Manual investigation'}")
                hardware_ids = issue.get("hardware_ids") or []
                if hardware_ids:
                    st.markdown("**Hardware IDs**")
                    for hardware_id in hardware_ids:
                        st.code(str(hardware_id), language=None)
                for detail in device_info.get("driver_details") or []:
                    st.caption(detail)
                if device_info.get("next_step"):
                    st.markdown("**Recommended next step**")
                    st.write(device_info["next_step"])

            if category == "Windows service":
                service_info = issue.get("service_intelligence") or {}
                state = service_info.get("current_status") or issue.get("status") or "Unavailable"
                startup = service_info.get("startup_type") or "Unavailable"
                expectation = str(service_info.get("state_expectation") or "unknown").replace("_", " ")
                st.markdown("**Windows service status**")
                st.write(f"Current state: {state} · Startup type: {startup} · Expected behavior: {expectation}.")
                st.write(service_info.get("diagnosis") or issue.get("rule_based_explanation") or "No diagnosis is available.")
                if service_info:
                    count = service_info.get("failure_count", 0)
                    st.write(f"Service failure history: {count} related event(s) in the available event window" +
                             ("; repeated failures detected." if service_info.get("repeated_failure") else "."))
                    for record in service_info.get("failure_events") or []:
                        st.caption(f"Event {record.get('event_id')} · {record.get('timestamp') or 'time unavailable'} · {str(record.get('message') or '')[:500]}")
                    changes = service_info.get("startup_type_changes") or []
                    if changes:
                        st.write(f"Startup-type change history: {len(changes)} event(s)" +
                                 ("; repeated changes detected." if service_info.get("repeated_startup_type_change") else "."))
                        for change in changes:
                            transition = f"{change.get('from') or 'previous type unavailable'} → {change.get('to') or 'new type unavailable'}"
                            st.caption(f"{change.get('timestamp') or 'Time unavailable'} · {transition}. Windows did not identify who changed it.")
                    recovery = service_info.get("recovery_configuration") or {}
                    if recovery.get("status") == "available":
                        actions = recovery.get("actions") or []
                        action_text = ", ".join(
                            f"{item.get('type')} ({item.get('delay_ms')} ms)" if item.get("delay_ms") is not None else str(item.get("type"))
                            for item in actions
                        ) if actions else "No recovery actions configured"
                        st.write(f"Configured failure recovery: {action_text}.")
                        if service_info.get("missing_recovery_actions"):
                            st.caption("This service has recorded failures but no configured recovery actions. Review the service owner's policy; AutoHeal will not change it.")
                    elif recovery.get("status"):
                        st.caption(f"Failure recovery configuration: {recovery.get('status')} ({recovery.get('error') or 'details unavailable'}).")
                st.markdown(f"**Repairability:** {'Approved start is available' if proposal else issue.get('manual_reason') or 'No automatic recovery action is available.'}")

            if category == "Restart & Crash":
                incident = issue.get("restart_incident") or {}
                st.markdown("**Incident diagnosis**")
                st.write(incident.get("diagnosis") or "The event records do not establish a cause.")
                st.write(f"Evidence confidence: {incident.get('confidence') or 'Cause unconfirmed'}")
                st.write(incident.get("evidence_limitations") or "Available event data may be incomplete.")
                actions = incident.get("related_recovery_proposals") or []
                if actions:
                    st.markdown("**Related approved-workflow actions**")
                    for action in actions:
                        st.write(f"{action.get('action')}: {action.get('diagnosis') or 'Existing event rule'}")
                        st.caption(f"Approval and verification: {action.get('approval_status')}; {action.get('verification_status')} (group {action.get('group_id') or 'unavailable'}).")
                else:
                    st.write("Repairability: No validated automatic recovery action; restart or shutdown is never automated.")
                timeline = incident.get("supporting_events") or []
                if timeline:
                    with st.expander(f"Incident timeline · {len(timeline)} event(s)", expanded=False):
                        for item in timeline:
                            line = f"{item.get('timestamp') or 'Time unavailable'} · {item.get('source') or 'Windows'} · Event {item.get('event_id', 'unknown')}"
                            if item.get("level"):
                                line += f" · {item['level']}"
                            st.markdown(f"**{line}**")
                            st.write(str(item.get("message") or "No message was recorded.")[:1000])

            if category == "TPM & BitLocker":
                security = issue.get("security_diagnosis") or {}
                st.markdown("**Diagnosis**")
                st.write(security.get("diagnosis") or issue.get("issue"))
                st.write(f"Repairability: {security.get('repairability') or 'Manual review'}")
                st.write(f"Risk: {security.get('risk') or 'Not assessed'}")
                st.markdown("**Confirmed evidence**")
                evidence = security.get("confirmed_evidence") or []
                if evidence:
                    for item in evidence:
                        if not isinstance(item, dict):
                            continue
                        parts = []
                        for key, label in (("status", "Status"), ("present", "Present"),
                                           ("ready", "Ready"), ("enabled", "Enabled"),
                                           ("activated", "Activated"),
                                           ("manufacturer", "Manufacturer"),
                                           ("specification_version", "Specification"),
                                           ("volume_status", "Volume"),
                                           ("protection_status", "Protection"),
                                           ("encryption_percentage", "Encrypted"),
                                           ("encryption_method", "Method"),
                                           ("event_id", "Event ID"), ("timestamp", "Time"),
                                           ("source", "Provider"), ("severity", "Level")):
                            value = item.get(key)
                            if value is not None:
                                parts.append(f"{label}: {value}")
                        if item.get("mount_point"):
                            parts.insert(0, f"Volume: {item['mount_point']}")
                        if parts:
                            st.write(" · ".join(parts))
                        if item.get("message"):
                            st.caption(str(item["message"])[:700])
                else:
                    st.write("No current TPM or BitLocker state was available.")
                for limit in security.get("evidence_limitations") or []:
                    st.caption(f"Evidence limitation: {limit}")
                for correlation in security.get("nearby_restart_incidents") or []:
                    st.info(
                        f"Nearby {correlation.get('classification') or 'restart'} incident at "
                        f"{correlation.get('timestamp') or 'unknown time'}; this timing does not prove a cause."
                    )
                if security.get("possible_explanations"):
                    st.markdown("**Possible explanations**")
                    for explanation in security["possible_explanations"]:
                        st.write(explanation)
                st.markdown("**Recommended next step**")
                st.write(security.get("next_step") or issue.get("next_step"))

            if category == "Disk & Restore Health":
                finding = issue.get("disk_restore_finding") or {}
                evidence = finding.get("evidence") or {}
                st.markdown("**Diagnosis**")
                st.write(finding.get("diagnosis") or issue.get("issue"))
                st.write(f"Repairability: {finding.get('repairability') or 'Manual investigation'}")
                if finding.get("kind") == "disk_volume":
                    free_value = evidence.get("free_percent")
                    free_text = f"{free_value}%" if free_value is not None else "Unavailable"
                    st.write(
                        f"Filesystem: {evidence.get('filesystem') or 'Unavailable'} · "
                        f"Free space: {free_text} · "
                        f"Windows status: {evidence.get('status') or 'Unavailable'}"
                    )
                elif finding.get("kind") == "physical_disk":
                    st.write(f"Health indicator: {evidence.get('health_status') or 'Unavailable'}")
                    st.write(f"Operational status: {evidence.get('operational_status') or 'Unavailable'}")
                elif finding.get("kind") == "restore_health":
                    for storage in evidence.get("shadow_storage") or []:
                        used = storage.get("used_bytes")
                        maximum = storage.get("max_bytes")
                        used_gb = f"{used / (1024 ** 3):.2f} GB" if isinstance(used, (int, float)) else "Unavailable"
                        max_gb = f"{maximum / (1024 ** 3):.2f} GB" if isinstance(maximum, (int, float)) else "Unavailable"
                        st.write(f"Shadow storage {storage.get('source_volume') or 'volume'}: {used_gb} used of {max_gb} maximum · {storage.get('utilization_percent') if storage.get('utilization_percent') is not None else 'Unavailable'}%.")
                    points = evidence.get("restore_points") or []
                    st.write(f"Restore points returned: {len(points)}" if points else "No restore-point records returned; this does not confirm that System Protection is disabled.")
                    for error in evidence.get("errors") or []:
                        st.caption(f"Monitoring limitation: {error}")
                    for event in evidence.get("events") or []:
                        st.markdown(f"**{event.get('timestamp') or 'Time unavailable'} · {event.get('source') or 'VSS'} · Event {event.get('event_id', 'unknown')} · {event.get('severity') or 'Level unavailable'}**")
                        st.write(str(event.get("message") or "No event message was recorded.")[:900])
                elif finding.get("kind") == "disk_events":
                    for event in evidence:
                        st.markdown(f"**{event.get('timestamp') or 'Time unavailable'} · {event.get('source') or 'Disk'} · Event {event.get('event_id', 'unknown')} · {event.get('severity') or 'Level unavailable'}**")
                        st.write(str(event.get("message") or "No event message was recorded.")[:900])
                st.markdown("**Recommended next step**")
                st.write(finding.get("next_step") or issue.get("next_step"))

            if category == "Disk cleanup":
                preview = issue.get("cleanup_preview") or {}
                st.write(f"Read-only preview: {preview.get('file_count', 0)} eligible file(s), about {preview.get('potential_space_mb', 0)} MB.")
                st.write("Only old, size-limited files in the approved temporary folder are eligible; the cleanup repeats path, age, size, and safety checks before removal.")

            if proposal:
                st.markdown("**Proposed action**")
                st.write(os_repair_action_label(proposal))
                st.caption(f"Risk / impact: {proposal.get('risk_level', 'Not assessed')}")
                st.write(proposal.get("reason") or "This action requires explicit approval.")
                if last_matches:
                    verification = (
                        last_outcome.get("verification_outcome")
                        or last_outcome.get("verification_status")
                        or (last_outcome.get("verification") or {}).get("status")
                        or "Not reported"
                    )
                    execution_status = str(last.get("status", "unknown")).lower()
                    verified = str(verification).lower() == "verified"
                    if execution_status in {"completed", "recovered"} and verified:
                        st.success("Repair status: Successful · verification passed")
                    elif execution_status in {"completed", "recovered"}:
                        st.info(f"Repair status: {last.get('status')} · verification: {verification}")
                    else:
                        st.error(f"Repair status: {last.get('status', 'unknown')} · verification: {verification}")
                elif attempted:
                    st.info("Repair status: Submitted in this session; see repair history for the recorded outcome.")
                else:
                    st.success("Repair status: Available · awaiting approval")

                if not attempted:
                    approve_col, reject_col = st.columns(2)
                    proposal_id = proposal["proposal_id"]
                    approve_key, reject_key = os_repair_button_keys(
                        issue, proposal, render_id=render_id
                    )
                    if approve_col.button("Approve & Repair", key=approve_key, type="primary"):
                        st.session_state.pending_heal = {
                            "subsystem": "OS", "snapshot": st.session_state.snapshot,
                            "decisions": [proposal], "diagnosis": proposal.get("root_cause", "OS repair proposal"),
                            "approval_request": proposal.get("approval_request"),
                            "proposal_id": proposal_id,
                        }
                        with st.spinner("Rechecking current OS state and dispatching through the approval workflow…"):
                            execute_pending()
                    if reject_col.button("Reject", key=reject_key):
                        st.session_state.pending_heal = {
                            "subsystem": "OS", "snapshot": st.session_state.snapshot,
                            "decisions": [proposal], "diagnosis": proposal.get("root_cause", "OS repair proposal"),
                            "approval_request": proposal.get("approval_request"),
                            "proposal_id": proposal_id,
                        }
                        reject_pending()
            else:
                repair_status = (
                    "Manual Intervention"
                    if issue.get("status") == "Manual intervention required"
                    or category in {"Windows service", "Device", "TPM & BitLocker"}
                    else "Diagnosis Only"
                )
                st.info(f"Repair status: {repair_status}")
                if issue.get("manual_reason"):
                    st.markdown("**Why automated repair is unavailable**")
                    st.write(issue["manual_reason"])
                if issue.get("next_step") and category != "Device":
                    st.markdown("**Recommended manual action**")
                    st.write(issue["next_step"])

        records = issue.get("records") or []
        if records:
            with st.expander(f"Historical event records · {len(records)}", expanded=False):
                for record in records:
                    timestamp = record.get("timestamp") or "Time unavailable"
                    source = record.get("source") or "Source unavailable"
                    event_id = record.get("event_id")
                    severity = record.get("severity")
                    line = f"{timestamp} · {source} · Event {event_id if event_id is not None else 'unknown'}"
                    if severity:
                        line += f" · {severity}"
                    st.markdown(f"**{line}**")
                    st.write(str(record.get("message") or "No event message was supplied.")[:1200])

    chat = st.session_state.get(chat_key)
    if chat and chat.get("open"):
        with st.expander("AI explanation and follow-up questions", expanded=True):
            for message in chat.get("messages", []):
                st.markdown("**AutoHeal AI**" if message.get("role") == "assistant" else "**You**")
                st.write(message.get("content", ""))
            with st.form(f"os_issue_ai_form_{render_identity}", clear_on_submit=True):
                question = st.text_input(
                    "Ask a follow-up about this issue",
                    key=f"os_issue_question_{render_identity}",
                    placeholder="For example: Is it safe to ignore?",
                )
                submitted = st.form_submit_button("Ask")
            if submitted and question.strip():
                answer = explain_os_issue(
                    issue, proposal,
                    question=question.strip(),
                    conversation=chat.get("messages", []),
                )
                chat["messages"].extend([
                    {"role": "user", "content": question.strip()},
                    {"role": "assistant", "content": answer},
                ])
                st.session_state[chat_key] = chat
                st.rerun()

def stage_heal(subsystem):
    """Analyze and stage a validated proposal; execution requires explicit approval."""
    result = analyze(subsystem)
    snapshot = result["snapshot"]
    decisions = result.get("decisions") or []
    # A subsystem-scoped button can only dispatch a decision relevant to that subsystem.
    issue_map = {"CPU": "High CPU Usage", "RAM": "High RAM Usage", "Disk": "Low Disk Space", "Network": "Network Issue"}
    target_issue = issue_map.get(subsystem)
    selected = [d for d in decisions if not target_issue or d.get("issue") == target_issue]
    if not selected:
        selected = [{"issue": target_issue, "selected_action": "no_action",
                     "root_cause": "No applicable issue", "reason": "No intervention is required."}]
    from healing.repair_approval import build_approval_request
    decision = selected[0]
    request = build_approval_request(
        decision.get("selected_action"), decision.get("target_pid"),
        decision.get("target_process"), decision.get("target_device"),
    )
    proposal_id = uuid.uuid4().hex
    st.session_state.pending_heal = {"subsystem": subsystem, "snapshot": snapshot,
                                     "investigations": result["investigations"], "decisions": selected,
                                     "diagnosis": result["diagnosis"],
                                     "decision_error": result.get("analysis_error_traceback"),
                                     "approval_request": request,
                                     "proposal_id": proposal_id}


def reject_pending():
    pending = st.session_state.get("pending_heal")
    if not pending:
        return
    decision = pending.get("decisions", [{}])[0]
    record = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subsystem": pending.get("subsystem"), "issue": decision.get("issue"),
        "action": decision.get("selected_action"), "status": "rejected",
        "reason": "Rejected by the user; no repair was executed.",
        "approval_result": "rejected", "before": {}, "after": {},
        "outcome": {"status": "rejected", "approval_result": "rejected"},
    }
    st.session_state.last_repair = record
    try:
        from logs.system_logs import save_system_log
        snap = pending.get("snapshot") or {}
        save_system_log(snap.get("cpu"), snap.get("ram"), snap.get("disk"),
                        snap.get("issues", []), pending.get("diagnosis", ""),
                        [{"issue": record["issue"], "action": record["action"],
                          "status": "rejected", "reason": record["reason"]}],
                        {"healing_decision": decision, "approval_result": "rejected"})
    except Exception:
        pass
    st.session_state.pending_heal = None


def execute_pending():
    pending = st.session_state.get("pending_heal")
    if not isinstance(pending, dict) or not pending.get("approval_request"):
        st.warning("This proposal has no supported exact-action approval request; no repair was run.")
        return
    confirmation_id = pending.get("proposal_id")
    executed_ids = st.session_state.setdefault("executed_repair_ids", set())
    from dashboard.approval_dispatch import consume_execution_token
    if not consume_execution_token(confirmation_id, executed_ids):
        st.warning("This confirmation is missing or has already been used. Start a new Heal action to prepare another repair.")
        return
    if not _REPAIR_LOCK.acquire(blocking=False):
        st.warning("Another repair is in progress. Wait for it to finish.")
        return
    from dashboard.repair_timing import run_timed_stage
    progress_status = st.status("Validating approval...", expanded=True)

    stage_labels = {
        "approval_validation": "Validating exact approval...",
        "fresh_measurements": "Checking current system state...",
        "fresh_os_validation": "Checking current OS findings and repair eligibility...",
        "fresh_investigation": "Checking current system state...",
        "safety_validation": "Performing safety checks...",
        "repair_and_verification": "Executing repair and verifying recovery...",
        "after_measurements": "Collecting after-repair measurements...",
        "dashboard_refresh": "Refreshing OS Repairs findings...",
        "history_logging": "Saving repair history...",
    }

    def update_progress(stage_name, state):
        label = stage_labels.get(stage_name, stage_name.replace("_", " ").capitalize())
        # Keep the status open across stage transitions. In particular, do not
        # show a completed UI state while later verification or history work runs.
        progress_status.update(label=label, state="error" if state == "failed" else "running")

    def timed(stage_name, operation):
        return run_timed_stage(stage_name, operation, progress=update_progress,
                               logger=_REPAIR_LOGGER)

    try:
        # Consume the confirmation before any backend call so a rerun cannot replay it.
        approval = {**pending["approval_request"], "approved": True}
        from healing.repair_approval import approval_matches
        approval_valid = timed("approval_validation", lambda: approval_matches(
            approval, pending["decisions"][0].get("selected_action"),
            pending["decisions"][0].get("target_pid"),
            pending["decisions"][0].get("target_process"),
            pending["decisions"][0].get("target_device"),
        ))
        # Recollect fresh measurements and OS findings immediately before execution.
        current = timed("fresh_measurements", collect_snapshot)
        staged = pending["decisions"][0]
        fresh_inv = []
        if pending["subsystem"] == "OS":
            fresh_os_scan = timed("fresh_os_validation", collect_os_repair_scan)
            current["system_health_report"] = fresh_os_scan["report"]
            staged_service = (staged.get("target_process")
                              if staged.get("selected_action") == "start_windows_service" else None)
            fresh_service = next((item for item in
                                  (current.get("service_health") or {}).get("services", [])
                                  if item.get("name") == staged_service), None)
            decision = next((item for item in fresh_os_scan["proposals"]
                             if item.get("proposal_id") == confirmation_id), None)
            if decision is None:
                if (approval_valid and staged_service
                        and str((fresh_service or {}).get("status", "")).casefold() == "running"):
                    decision = {**staged, "reason": "Service is already running; no start command was needed."}
                    outcome = {"status": "already_running", "approval_result": "approved",
                               "attempted": False, "execution_attempted": False,
                               "verification_outcome": "verified", "verified_status": "running",
                               "reason": decision["reason"], "decision": decision}
                else:
                    decision = {**staged, "selected_action": "manual_review",
                                "reason": "The fresh OS scan no longer supports this exact repair target."}
                    outcome = {"status": "skipped", "approval_result": "stale",
                               "reason": decision["reason"], "decision": decision}
            else:
                from dashboard.approval_dispatch import dispatch_approved_repair
                outcome = timed("repair_and_verification", lambda: dispatch_approved_repair(decision, current, approval, "OS"))
                outcome = outcome or {"status": "unknown"}
                outcome["decision"] = decision
        else:
            fresh_inv = timed("fresh_investigation", lambda: investigate(current, pending["subsystem"]))
            from agent.agent_controller import validate_decision
            issue = {"CPU": "High CPU Usage", "RAM": "High RAM Usage", "Network": "Network Issue"}.get(pending["subsystem"])
            validation_investigations = (
                agent_investigation_envelope(fresh_inv)
                if pending["subsystem"] in {"CPU", "RAM", "Network"} else fresh_inv
            )
            decision = timed("safety_validation", lambda: validate_decision(dict(staged), current, validation_investigations))
            if issue and decision.get("issue") not in (None, issue):
                decision = {"issue": issue, "selected_action": "manual_review",
                            "reason": "Fresh safety validation returned a decision for a different subsystem."}
            from config import RAM_THRESHOLD
            if pending["subsystem"] == "RAM" and current.get("ram", 0) <= RAM_THRESHOLD:
                decision = {**decision, "selected_action": "manual_review",
                            "reason": "RAM usage is now below the configured healing threshold; no repair was run."}
        if decision.get("selected_action") == "manual_review":
            outcome = {"status": "skipped", "reason": decision.get("reason", "Fresh safety validation requires manual review."),
                       "decision": decision}
        elif decision.get("selected_action") in {"no_action", "manual_review"}:
            outcome = {"status": "manual_review" if decision.get("selected_action") != "no_action" else "skipped",
                       "reason": decision.get("reason", "No executable action is available."),
                       "decision": decision}
        elif pending["subsystem"] != "OS":
            from dashboard.approval_dispatch import dispatch_approved_repair
            outcome = timed("repair_and_verification", lambda: dispatch_approved_repair(
                decision, current, approval, pending["subsystem"]))
            outcome = outcome or {"status": "unknown"}
            outcome["decision"] = decision
        after = timed("after_measurements", collect_snapshot)
        record = {"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                  "subsystem": pending["subsystem"],
                  "proposal_id": confirmation_id,
                  "issue": (decision.get("issue") if 'decision' in locals() and decision else pending["subsystem"]),
                  "action": (decision.get("selected_action") if 'decision' in locals() and decision else "manual_review"),
                  "status": outcome.get("status", "unknown"), "reason": outcome.get("reason", outcome.get("message", "")),
                  "approval_result": outcome.get("approval_result", "approved"),
                  "before": {k: current[k] for k in ("cpu", "ram", "disk")},
                  "after": {k: after[k] for k in ("cpu", "ram", "disk")}, "outcome": outcome}
        st.session_state.last_repair = record
        try:
            from logs.system_logs import save_system_log
            timed("history_logging", lambda: save_system_log(current["cpu"], current["ram"], current["disk"], current["issues"],
                            pending.get("diagnosis", "Dashboard-confirmed repair"),
                            [{"issue": record["issue"], "status": record["status"],
                              "action": record["action"], "reason": record["reason"],
                              "proposal_id": confirmation_id,
                              "approval_result": record["approval_result"],
                              "execution_attempted": outcome.get("attempted", outcome.get("execution_attempted")),
                              "command_succeeded": outcome.get("action_succeeded"),
                              "problem_resolved": outcome.get("network_recovered"),
                              "verification_outcome": outcome.get("verification_outcome")
                                  or outcome.get("verification_status")
                                  or ("verified" if outcome.get("final_network_healthy") is True
                                      else "failed" if outcome.get("verification_performed") else None),
                              "before_metrics": record["before"], "after_metrics": record["after"]}],
                            {"investigations": fresh_inv, "healing_decision": outcome.get("decision"),
                             "approval_result": record["approval_result"],
                             "repair_result": outcome, "network": after["network"]}))
        except Exception as log_error:
            st.warning(f"Repair result is shown here, but the system history file could not be updated ({type(log_error).__name__}).")
        if pending["subsystem"] == "OS":
            # The fresh validation scan already collected broad OS evidence. Reuse it
            # and replace only the service section with the after-action snapshot.
            report = dict((st.session_state.get("os_repair_scan") or {}).get("report")
                          or current.get("system_health_report") or {})
            report["services"] = after.get("service_health") or report.get("services") or {}
            st.session_state.os_repair_scan = timed(
                "dashboard_refresh", lambda: collect_os_repair_scan(report=report))
        st.session_state.pending_heal = None
        final_status = str(outcome.get("status", "unknown")).lower()
        verification = outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
        verified = (
            outcome.get("verification_outcome") == "verified"
            or outcome.get("verification_status") == "verified"
            or verification.get("status") == "verified"
            or (outcome.get("verification_performed") is True
                and outcome.get("final_network_healthy") is True)
            or outcome.get("verified_status") == "running"
        )
        if final_status == "already_running" and verified:
            progress_status.update(label="No action needed; the service is already running.", state="complete")
        elif final_status in {"completed", "recovered"} and verified:
            progress_status.update(label="Repair completed.", state="complete")
        elif final_status in {"blocked", "skipped", "manual_review", "awaiting_approval"}:
            progress_status.update(label="Repair requires manual review; no successful repair is claimed.", state="complete")
        else:
            progress_status.update(label=f"Repair finished: {final_status}. Check verification and details below.", state="error")
    except Exception as error:
        st.session_state.last_repair = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "subsystem": pending.get("subsystem"),
            "proposal_id": confirmation_id,
            "issue": pending.get("decisions", [{}])[0].get("issue", pending["subsystem"]),
            "action": pending.get("decisions", [{}])[0].get("selected_action", "unknown"),
            "status": "failed", "reason": f"Dashboard repair flow failed: {type(error).__name__}: {str(error)[:250]}",
            "before": {}, "after": {}, "outcome": {"status": "failed", "reason": str(error)[:250]},
        }
        st.error(st.session_state.last_repair["reason"])
        progress_status.update(label="Repair failed. See the error and history details below.", state="error")
        if "current" in locals():
            try:
                from logs.system_logs import save_system_log
                timed("history_logging", lambda: save_system_log(current["cpu"], current["ram"], current["disk"], current["issues"],
                                "Dashboard repair flow error",
                                [{"issue": st.session_state.last_repair["issue"],
                                  "status": "failed", "action": st.session_state.last_repair["action"],
                                  "reason": st.session_state.last_repair["reason"]}],
                                {"investigations": locals().get("fresh_inv", []),
                                 "repair_result": st.session_state.last_repair["outcome"]}))
            except Exception as log_error:
                st.warning(f"The failed repair attempt could not be written to history ({type(log_error).__name__}).")
        st.session_state.pending_heal = None
    finally:
        _REPAIR_LOCK.release()


st.title("AutoHeal AI")
st.caption("Infrastructure control center · monitoring is read-only; repairs require explicit approval")
if "active_dashboard_page" not in st.session_state:
    st.session_state.active_dashboard_page = "Overview"
if st.session_state.active_dashboard_page not in {item[0] for item in DASHBOARD_PAGES}:
    st.session_state.active_dashboard_page = "Overview"
with st.sidebar:
    st.subheader("AutoHeal Console")
    st.caption("INFRASTRUCTURE OPERATIONS")
    current_section = None
    for page_name, icon, section in DASHBOARD_PAGES:
        if section != current_section:
            st.markdown(f"**{section}**")
            current_section = section
        slug = page_name.lower().replace(" & ", "_").replace(" ", "_")
        active_suffix = "_active" if st.session_state.active_dashboard_page == page_name else ""
        with st.container(key=f"nav_item_{slug}{active_suffix}"):
            st.button(
                f"{icon}  {page_name}", key=f"navigate_{slug}",
                on_click=set_active_dashboard_page, args=(page_name,),
            )
    st.divider()
    if st.button("↻ Refresh Dashboard", width="stretch", key="refresh_dashboard"):
        st.session_state.pop("analysis", None)
        try:
            st.session_state.snapshot = collect_snapshot()
        except Exception as error:
            st.warning(f"Refresh could not complete ({type(error).__name__}). The last snapshot is still shown.")
    st.caption("Monitoring and network checks are read-only.")
active_page = st.session_state.active_dashboard_page

if "snapshot" not in st.session_state:
    try:
        st.session_state.snapshot = collect_snapshot()
    except Exception as error:
        st.error(f"Could not collect system measurements ({type(error).__name__}).")
        st.stop()
snapshot = st.session_state.snapshot
if "os_repair_scan" not in st.session_state:
    # Full OS diagnostics run only from the explicit scan action or a fresh
    # approval/execution safety check; ordinary startup/reruns reuse this state.
    st.session_state.os_repair_scan = {
        "report": {}, "issues": [], "proposals": [], "errors": [],
        "scan_status": "not_scanned",
    }
history = read_history()
health = "Critical" if any("critical" in str(i).lower() for i in snapshot["issues"]) else "Warning" if snapshot["issues"] else "Healthy"
st.markdown(f"### System health: {'🔴' if health == 'Critical' else '🟠' if health == 'Warning' else '🟢'} {health}")
overview_cols = st.columns(5)
for col, label, value in zip(overview_cols, ["CPU", "RAM", "Disk", "Internet", "DNS"],
                             [display_number(snapshot.get("cpu")), display_number(snapshot.get("ram")), display_number(snapshot.get("disk")),
                              "Unavailable" if snapshot['network'].get('internet_reachable') is None else "Online" if snapshot['network'].get('internet_reachable') else "Offline",
                              "Unavailable" if snapshot['network'].get('dns_working') is None else "Working" if snapshot['network'].get('dns_working') else "Issue"]):
    col.metric(label, value)
if snapshot["issues"]:
    st.warning("Active issues: " + " · ".join(snapshot["issues"]))
    issue_rows = []
    for issue in snapshot["issues"]:
        severity = "Critical" if issue == "Network Issue" and snapshot["network"].get("internet_reachable") is False else "Warning"
        issue_rows.append({"Issue": issue, "Severity": severity, "Status": "Detected"})
    st.dataframe(issue_rows, width="stretch", hide_index=True)
else:
    st.success("No active problems detected by the configured thresholds.")

if active_page == "Overview":
    st.subheader("Live system status")
    action_cols = st.columns([1, 1, 2])
    if action_cols[0].button("⟳ Refresh Dashboard", key="overview_refresh"):
        try:
            st.session_state.snapshot = collect_snapshot()
            st.session_state.pop("analysis", None)
            st.rerun()
        except Exception as error:
            st.warning(f"Refresh could not complete ({type(error).__name__}); showing the last snapshot.")
    if action_cols[1].button("Run System Scan", key="overview_system_scan", type="primary"):
        with st.status("Refreshing measurements and scanning OS health…", expanded=True) as scan_status:
            try:
                run_dashboard_system_scan()
                scan_status.update(label="System scan complete. Review the refreshed findings.", state="complete")
                st.rerun()
            except Exception as error:
                scan_status.update(label=f"System scan could not complete ({type(error).__name__}).", state="error")
                st.warning("The previous measurements and OS findings remain available.")
    action_cols[2].caption("Fresh measurements and OS diagnostics run only when requested.")
    cols = st.columns(4)
    cols[0].metric("CPU usage", display_number(snapshot.get("cpu")))
    cols[1].metric("Memory", display_number(snapshot.get("ram")),
                   f"{display_number(snapshot.get('ram_available_gb'), ' GB')} available")
    cols[2].metric("Disk", display_number(snapshot.get("disk")),
                   f"{display_number(snapshot.get('disk_free_gb'), ' GB')} free of {display_number(snapshot.get('disk_total_gb'), ' GB')}")
    cols[3].metric("Network latency", f"{snapshot['network'].get('latency_ms') if snapshot['network'].get('latency_ms') is not None else '—'} ms",
                   f"Packet loss: {snapshot['network'].get('packet_loss_pct', '—')}%")
    st.caption(f"Measured {snapshot['timestamp']} · Disk volume: {snapshot['disk_path']}")
    prior_os_scan = st.session_state.get("os_repair_scan") or {}
    prior_report = prior_os_scan.get("report") or {}
    st.metric("Overall OS health", prior_report.get("overall_status", "Not scanned"))
    if not prior_report:
        st.caption("Run Scan OS health to include Windows services, devices, events, updates, activation, security, and restore status in the overall result.")
    if snapshot.get("errors"):
        st.caption("Some measurements unavailable: " + "; ".join(snapshot["errors"]))
    if snapshot["network"].get("problems"):
        st.error("Network: " + "; ".join(snapshot["network"]["problems"]))
    os_info = snapshot.get("os_health") or {}
    services = snapshot.get("service_health") or {}
    st.subheader("Operating system and services")
    os_cols = st.columns(3)
    os_cols[0].metric("Operating system", os_info.get("os_name") or os_info.get("caption") or "Unavailable")
    os_cols[1].metric("Version", os_info.get("windows_version") or os_info.get("build_number") or "Unavailable")
    service_summary = services.get("summary") or {}
    os_cols[2].metric("Unhealthy services", service_summary.get("unhealthy", "Unavailable"))
    service_rows = [item for item in (services.get("services") or []) if isinstance(item, dict)]
    if service_rows:
        st.dataframe(service_rows, width="stretch", hide_index=True)
    elif services.get("errors"):
        st.caption("Service health unavailable: " + str(services.get("errors"))[:240])
    if st.button("Analyze all subsystems", key="analyze_overview"):
        with st.spinner("Collecting fresh data and investigating detected issues…"):
            render_analysis(analyze_general())
    if "analysis" in st.session_state and st.session_state.analysis.get("subsystem") == "General":
        render_analysis(st.session_state.analysis)
    st.subheader("Recent healing activity")
    if history:
        for rec in reversed(history[-5:]):
            for repair in rec.get("repair_results", []) or []:
                st.write(f"{rec.get('timestamp', '—')} · {repair.get('issue', 'Issue')} · {repair.get('action', '—')} · {repair.get('status', 'unknown')}")
    else:
        st.info("No healing activity is recorded yet.")
    st.subheader("Recent AI investigations")
    recent_ai = [record for record in reversed(history)
                 if isinstance(record, dict) and (
                     record.get("ai_diagnosis") or record.get("agent_details")
                 )][:5]
    if recent_ai:
        for record in recent_ai:
            details = record.get("agent_details") or {}
            issue_names = record.get("detected_issues") or record.get("issues") or []
            with st.expander(f"{record.get('timestamp', 'Time unavailable')} · {', '.join(map(str, issue_names)) or 'Investigation'}"):
                st.write(record.get("ai_diagnosis") or "No diagnosis was recorded.")
                decisions = details.get("healing_decisions") or [details.get("healing_decision")]
                for decision in (item for item in decisions if isinstance(item, dict)):
                    st.caption(
                        f"{decision.get('issue', 'Issue')} · {decision.get('selected_action', 'No action')} · "
                        f"{decision.get('confidence', 'Confidence not recorded')}"
                    )
    else:
        st.info("No AI investigations are recorded yet.")
    st.subheader("Quick navigation")
    quick_cols = st.columns(4)
    for col, page in zip(quick_cols, ("System Monitoring", "Process Manager", "Network Center", "OS Repairs")):
        col.button(page, key=f"quick_nav_{page.lower().replace(' ', '_')}",
                   on_click=set_active_dashboard_page, args=(page,))
    trend_rows = []
    for record in history:
        if not isinstance(record, dict):
            continue
        row = {label: record.get(field) for label, field in (
            ("CPU", "cpu_usage"), ("RAM", "ram_usage"), ("Disk", "disk_usage"),
        )}
        if any(isinstance(value, (int, float)) and not isinstance(value, bool)
               for value in row.values()):
            trend_rows.append(row)
    if trend_rows:
        st.subheader("Recorded resource trends")
        visible_trends = trend_rows[-50:]
        st.line_chart({label: [row.get(label) for row in visible_trends]
                       for label in ("CPU", "RAM", "Disk")
                       if any(isinstance(row.get(label), (int, float)) for row in visible_trends)})
        st.caption("Trend lines use saved measurements only.")
    st.caption("Bulk healing is unavailable. Each supported repair remains tied to its existing individual approval workflow.")

page_subsystems = {
    "System Monitoring": [
        ("CPU", "CPU health"), ("RAM", "Memory health"), ("Disk", "Disk capacity"),
    ],
    "Network Center": [("Network", "Connectivity")],
    "AI Operations": [("AI Agent", "AI operations and investigations")],
}
if active_page == "Network Center":
    st.caption("Diagnostics are read only. Any repair proposal uses the existing approval workflow and requires explicit approval.")
for subsystem, title in page_subsystems.get(active_page, []):
    with st.container():
        st.subheader(title)
        if subsystem == "CPU":
            st.metric("CPU usage", display_number(snapshot.get("cpu")))
        elif subsystem == "RAM":
            st.metric("RAM usage", display_number(snapshot.get("ram")), f"{display_number(snapshot.get('ram_available_gb'), ' GB', 2)} available")
        elif subsystem == "Disk":
            c = st.columns(3); c[0].metric("Capacity", display_number(snapshot.get("disk_total_gb"), " GB")); c[1].metric("Used", display_number(snapshot.get("disk_used_gb"), " GB")); c[2].metric("Free", display_number(snapshot.get("disk_free_gb"), " GB"))
            if isinstance(snapshot.get("disk"), (int, float)) and snapshot["disk"] >= 90: st.warning("Disk space is above the configured warning threshold.")
            st.caption("Cleanup support is preview-only; this dashboard does not delete files.")
        elif subsystem == "Network":
            n = snapshot.get("network") or {}
            internet = n.get("internet_reachable")
            dns_ok = n.get("dns_working")

            st.markdown("### A. Internet Status")
            internet_cols = st.columns([3, 1])
            internet_style = network_state_style(internet)
            if internet_style == "success":
                internet_cols[0].success("Online - AutoHeal can reach an internet test target.")
            elif internet_style == "error":
                internet_cols[0].error("Offline - AutoHeal could not reach an internet test target.")
            else:
                internet_cols[0].warning("Unavailable - Internet status was not measured.")
            internet_cols[1].metric("Connection status", "Online" if internet is True else "Offline" if internet is False else "Unavailable")
            if internet_cols[1].button("Refresh connectivity", key="network_center_refresh"):
                try:
                    st.session_state.snapshot = collect_snapshot()
                    st.rerun()
                except Exception as error:
                    st.warning(f"Connectivity refresh could not complete ({type(error).__name__}); the previous results remain visible.")

            st.markdown("### B. DNS Status")
            dns_cols = st.columns(3)
            dns_style = network_state_style(dns_ok)
            if dns_style == "success":
                dns_cols[0].success("Working - Names can be translated into network addresses.")
            elif dns_style == "error":
                dns_cols[0].error("Failed - Name lookup did not succeed.")
            else:
                dns_cols[0].warning("Unavailable - DNS status was not measured.")
            dns = n.get("dns_configuration") or {}
            dns_cols[1].metric("Configured DNS server", ", ".join(dns.get("servers") or []) or "Unavailable")
            dns_cols[2].metric("DNS adapter", dns.get("adapter") or "Unavailable")
            with st.expander("DNS diagnostic details", expanded=False):
                st.caption("DNS (Domain Name System) looks up website names to find their network addresses.")
                checks = dns.get("checks") or []
                if checks:
                    st.dataframe([{"Server": item.get("server", "Unavailable"), "Responding": "Yes" if item.get("resolves") is True else "No" if item.get("resolves") is False else "Not measured"} for item in checks if isinstance(item, dict)], width="stretch", hide_index=True)
                else:
                    st.caption("No per-server DNS check details were returned.")
                st.write("DNS configuration:", dns if dns else "Unavailable")

            st.markdown("### C. Connection Quality")
            quality_cols = st.columns(4)
            quality_cols[0].metric("Latency", f"{n.get('latency_ms')} ms" if n.get("latency_ms") is not None else "Unavailable", help="Time for a probe to reach a test target and return; lower is usually faster.")
            quality_cols[1].metric("Packet loss", f"{n.get('packet_loss_pct')}%" if n.get("packet_loss_pct") is not None else "Unavailable", help="Share of network probes that did not reach a target.")
            gateway = n.get("gateway_reachable")
            quality_cols[2].metric("Gateway ping", "Responded" if gateway is True else "No response" if gateway is False else "Unavailable", help="The gateway connects your local network to other networks. Some gateways block ping.")
            local = n.get("local_connectivity")
            quality_cols[3].metric("Local connectivity", "Available" if local is True else "Unavailable" if local is False else "Not measured", help="Whether an active network adapter has a usable local address.")
            st.caption(f"Default gateway: {n.get('default_gateway') or 'Unavailable'}")
            with st.expander("Connection test details", expanded=False):
                targets = n.get("targets") or []
                if targets:
                    st.dataframe([{"Test target": item.get("host", "Unavailable"), "Status": "Reached" if item.get("reachable") is True else "No response", "Successful probes": item.get("successes"), "Probes": item.get("attempts")} for item in targets if isinstance(item, dict)], width="stretch", hide_index=True)
                else:
                    st.caption("No connection test details were returned.")

            st.markdown("### D. Network Adapters")
            adapters = n.get("adapter_states") or n.get("active_adapters") or []
            fields = ("name", "status", "physical", "virtual", "interface_description", "mac_address", "link_speed", "ipv4_addresses", "ipv6_addresses", "ipv4_gateways", "dns_servers")
            display_adapters = []
            for item in adapters:
                if not isinstance(item, dict):
                    continue
                row = {key: item[key] for key in fields if item.get(key) is not None}
                if "physical" in row or "virtual" in row:
                    row["type"] = "Physical" if row.get("physical") is True else "Virtual" if row.get("virtual") is True or row.get("physical") is False else "Unknown"
                    row.pop("physical", None)
                    row.pop("virtual", None)
                display_adapters.append(row)
            if display_adapters:
                st.dataframe(display_adapters, width="stretch", hide_index=True)
            else:
                st.info("No adapter details are available for this check.")
            st.caption("An adapter is the hardware or software interface that connects this device to a network.")
            if n.get("adapter_errors"):
                with st.expander("Adapter diagnostic details", expanded=False):
                    for message in n["adapter_errors"]:
                        st.caption(str(message))
            os_scan = st.session_state.get("os_repair_scan") or {}
            event_report = (os_scan.get("report") or {}).get("event_logs") or {}
            render_network_diagnosis(n, event_report.get("events") or [])
        elif subsystem == "AI Agent":
            if history:
                for rec in reversed(history[-10:]):
                    details = rec.get("agent_details") or {}
                    if details:
                        with st.expander(f"{rec.get('timestamp', '—')} · {', '.join(rec.get('detected_issues', [])) or 'No issue'}"):
                            st.write("Root cause / diagnosis:", rec.get("ai_diagnosis", "Unavailable"))
                            decisions = details.get("healing_decisions") or [details.get("healing_decision")]
                            decisions = [item for item in decisions if isinstance(item, dict)]
                            if decisions:
                                st.markdown("**Decision**")
                                st.dataframe([{"Issue": item.get("issue"), "Action": item.get("selected_action"),
                                               "Target": item.get("target_process") or item.get("target_device"),
                                               "Approval required": item.get("requires_approval"),
                                               "Reason": item.get("reason")} for item in decisions],
                                             width="stretch", hide_index=True)
                            investigations = details.get("investigations") or []
                            if investigations:
                                st.write("Investigations:", ", ".join(
                                    f"{item.get('tool', 'check')} ({investigation_status(item.get('result'))})"
                                    for item in investigations if isinstance(item, dict)))
                            execution = details.get("repair_result") or {}
                            execution = execution if isinstance(execution, dict) else {}
                            st.write("Execution:", execution.get("status", "Unavailable"))
                            st.write("Action:", execution.get("action", "Unavailable"))
                            st.write("Reason:", execution.get("reason", "No reason recorded."))
                            st.write("Verification:", execution.get("verification_status") or execution.get("verification_outcome") or "Not recorded")
            st.write("Current issues:", snapshot["issues"] or "None")
            if st.button("Analyze overall system", key="analyze_general_agent"):
                with st.spinner("Running read-only overall system analysis…"):
                    render_analysis(analyze_general())
        st.divider()
        if subsystem != "AI Agent":
            c1, c2 = st.columns(2)
            if c1.button(f"Analyze {subsystem}", key=f"analyze_{subsystem}"):
                with st.spinner(f"Analyzing {subsystem.lower()} (read-only)…"):
                    render_analysis(analyze(subsystem))
            if c2.button(f"Propose {subsystem} repair", key=f"heal_{subsystem}"):
                with st.spinner("Preparing a fresh, safety-validated repair decision…"):
                    stage_heal(subsystem)
        active = st.session_state.get("analysis")
        active_tab = "General" if subsystem == "AI Agent" else subsystem
        if active and active.get("subsystem") == active_tab:
            render_analysis(active)
        pending = st.session_state.get("pending_heal")
        if pending and pending["subsystem"] == subsystem:
            st.warning("Pending approval · approval is tied to this exact action and target. Execution revalidates fresh measurements.")
            if pending.get("decision_error"):
                with st.expander("Decision error details (full traceback)"):
                    st.code(pending["decision_error"], language="text")
            proposal = pending["decisions"][0]
            st.markdown("**AI diagnosis**")
            st.write(pending.get("diagnosis") or proposal.get("root_cause") or "Diagnosis unavailable")
            target = proposal.get("target_process") or proposal.get("target_device") or proposal.get("target_pid") or "System"
            risk = proposal.get("risk_level") or "Review required"
            st.dataframe([{
                "Problem": proposal.get("issue") or "Unknown issue",
                "Diagnosis": proposal.get("root_cause") or "See diagnosis above",
                "Proposed action": proposal.get("selected_action") or "Diagnosis only",
                "Target": str(target), "Risk / impact": risk,
                "Approval status": "Pending" if pending.get("approval_request") else "Unavailable",
            }], width="stretch", hide_index=True)
            action = proposal.get("selected_action")
            if pending.get("approval_request") and action not in {"manual_review", "no_action"}:
                approve_col, reject_col = st.columns(2)
                if approve_col.button("Approve and execute", key=f"approve_{subsystem}", type="primary"):
                    with st.spinner("Revalidating and executing the approved action…"):
                        execute_pending()
                if reject_col.button("Reject proposal", key=f"reject_{subsystem}"):
                    reject_pending()
            else:
                st.info("No allowlisted repair proposal is available. This finding remains diagnosis only.")
        if subsystem == "Disk":
            st.subheader("Disk Healing Results")
            st.info("Disk health repair is out of scope. Approved temporary-file cleanup uses the existing safe cleanup action.")
        last = st.session_state.get("last_repair")
        legacy_issue = {"CPU": "High CPU Usage", "RAM": "High RAM Usage",
                        "Network": "Network Issue"}.get(subsystem)
        if last and (last.get("subsystem") == subsystem or
                     (not last.get("subsystem") and last.get("issue") == legacy_issue)):
            {"CPU": render_cpu_result, "RAM": render_ram_result,
             "Network": render_network_result}.get(subsystem, lambda *_: None)(st, last)
            with st.expander("Execution result details"):
                outcome = last.get("outcome") or {}
                st.write("Status:", outcome.get("status", "Unavailable"))
                st.write("Action:", outcome.get("action", last.get("action", "Unavailable")))
                st.write("Approval:", outcome.get("approval_result", last.get("approval_result", "Not recorded")))
                st.write("Attempted:", outcome.get("attempted", outcome.get("execution_attempted", "Not recorded")))
                st.write("Verification:", outcome.get("verification_status") or outcome.get("verification_outcome") or "Not recorded")
                st.write("Reason:", outcome.get("reason") or last.get("reason") or "No reason recorded.")

if active_page == "System Monitoring":
    st.subheader("Resource trends")
    control_cols = st.columns(2)
    if control_cols[0].button("Refresh measurements", key="monitoring_refresh"):
        try:
            st.session_state.snapshot = collect_snapshot()
            st.rerun()
        except Exception as error:
            st.warning(f"Measurements could not be refreshed ({type(error).__name__}).")
    if control_cols[1].button("Run System Scan", key="monitoring_system_scan"):
        try:
            with st.spinner("Refreshing measurements and scanning OS health…"):
                run_dashboard_system_scan()
            st.rerun()
        except Exception as error:
            st.warning(f"System scan could not complete ({type(error).__name__}); the previous OS report remains available.")

    metric_fields = {"CPU": "cpu_usage", "RAM": "ram_usage", "Disk": "disk_usage"}
    metric_cols = st.columns([1, 2])
    selected_metric = metric_cols[0].selectbox("Metric", list(metric_fields), key="monitoring_metric_selection")
    samples = []
    for record in history:
        if not isinstance(record, dict):
            continue
        try:
            stamp = datetime.strptime(str(record.get("timestamp"))[:19], "%Y-%m-%d %H:%M:%S")
            value = record.get(metric_fields[selected_metric])
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                samples.append({"timestamp": stamp, "value": float(value)})
        except (TypeError, ValueError):
            continue
    if samples:
        first_day, last_day = samples[0]["timestamp"].date(), samples[-1]["timestamp"].date()
        date_range = metric_cols[1].date_input(
            "Historical date range", value=(first_day, last_day), min_value=first_day,
            max_value=last_day, key="monitoring_date_range",
        )
        visible_samples = samples
        if isinstance(date_range, tuple) and len(date_range) == 2:
            start_day, end_day = date_range
            visible_samples = [item for item in samples
                               if start_day <= item["timestamp"].date() <= end_day]
        if visible_samples:
            st.line_chart({selected_metric: [item["value"] for item in visible_samples]})
            st.dataframe([{"Time": item["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                           selected_metric: item["value"]} for item in visible_samples[-100:]],
                         width="stretch", hide_index=True)
        else:
            st.info("No stored measurements fall within this date range.")
        st.caption("Charts use recorded system history; no historical values are synthesized.")
    else:
        st.info("No timestamped CPU, RAM or disk measurements are available in system history yet.")

    st.subheader("Network activity")
    try:
        counters = psutil.net_io_counters()
        network_cols = st.columns(2)
        network_cols[0].metric("Bytes received", f"{counters.bytes_recv:,}")
        network_cols[1].metric("Bytes sent", f"{counters.bytes_sent:,}")
        st.caption("Cumulative interface counters since startup; use Network Center for connectivity diagnostics.")
    except Exception as error:
        st.info(f"Network activity counters are unavailable ({type(error).__name__}).")

    st.subheader("Service health")
    service_data = snapshot.get("service_health") or {}
    service_summary = service_data.get("summary") or {}
    service_cols = st.columns(3)
    service_cols[0].metric("Running", service_summary.get("running", "Unavailable"))
    service_cols[1].metric("Stopped", service_summary.get("stopped", "Unavailable"))
    service_cols[2].metric("Unhealthy", service_summary.get("unhealthy", "Unavailable"))
    service_rows = [item for item in (service_data.get("services") or []) if isinstance(item, dict)]
    if service_rows:
        st.dataframe(service_rows, width="stretch", hide_index=True)
    elif service_data.get("errors"):
        st.warning("Service state is unavailable: " + "; ".join(map(str, service_data["errors"])))

if active_page == "Process Manager":
    st.subheader("Process Manager")
    st.caption("Read-only process inspection. Protected processes are identified; no terminate action is available here.")
    if st.button("Refresh Process List", key="refresh_process_inventory") or "process_inventory" not in st.session_state:
        try:
            with st.spinner("Sampling process CPU and memory usage…"):
                from monitoring.process_analyzer import analyze_processes
                st.session_state.process_inventory = analyze_processes()
                st.session_state.process_inventory_error = None
        except Exception as error:
            st.session_state.process_inventory = []
            st.session_state.process_inventory_error = f"Process inspection failed ({type(error).__name__})."
    if st.session_state.get("process_inventory_error"):
        st.warning(st.session_state.process_inventory_error)
    from config import PROTECTED_PROCESSES
    process_rows = []
    for item in st.session_state.get("process_inventory") or []:
        if not isinstance(item, dict):
            continue
        process_name, process_pid = str(item.get("name") or "Unknown"), item.get("pid")
        try:
            status = psutil.Process(process_pid).status()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, TypeError, ValueError):
            status = "Unavailable"
        is_protected = ((process_pid is not None and process_pid <= 4)
                        or process_name.casefold() in PROTECTED_PROCESSES)
        process_rows.append({
            "Process": process_name, "PID": process_pid,
            "CPU %": item.get("cpu"), "RAM %": item.get("ram"),
            "Status": status, "Protection": "Protected" if is_protected else "Standard",
        })
    process_search = st.text_input("Search process name or PID", key="process_search")
    sort_by = st.selectbox("Sort processes by", ["CPU %", "RAM %", "Process"], key="process_sort")
    filtered_processes = [item for item in process_rows
                          if process_search.casefold() in str(item["Process"]).casefold()
                          or process_search.casefold() in str(item["PID"]).casefold()]
    filtered_processes.sort(
        key=lambda item: ((item.get(sort_by) or 0) if sort_by != "Process"
                          else str(item.get(sort_by) or "").casefold()),
        reverse=sort_by != "Process",
    )
    st.dataframe(filtered_processes, width="stretch", hide_index=True)
    if filtered_processes:
        selected_process = st.selectbox(
            "View process details", filtered_processes,
            format_func=lambda item: f"{item['Process']} · PID {item['PID']}",
            key="process_detail_selection",
        )
        st.markdown("#### Process details")
        detail_cols = st.columns(4)
        detail_cols[0].metric("PID", selected_process.get("PID", "Unavailable"))
        detail_cols[1].metric("CPU", display_number(selected_process.get("CPU %")))
        detail_cols[2].metric("RAM", display_number(selected_process.get("RAM %")))
        detail_cols[3].metric("Protection", selected_process.get("Protection", "Unknown"))
        try:
            process_detail = psutil.Process(selected_process["PID"]).as_dict(
                attrs=["pid", "name", "status", "exe", "create_time"], ad_value="Unavailable",
            )
            st.json(process_detail)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            st.info("This process exited or its details are unavailable at the current permission level.")

if active_page == "Settings":
    import config
    from monitoring import network_monitor
    st.subheader("Settings & configuration")
    st.caption("Configuration is read-only in this console. Changes must be made through project configuration and reviewed before restart.")
    st.markdown("#### Detection and healing thresholds")
    st.dataframe([
        {"Setting": "CPU detection threshold", "Value": f"{config.CPU_THRESHOLD}%", "Mode": "Read-only"},
        {"Setting": "RAM detection threshold", "Value": f"{config.RAM_THRESHOLD}%", "Mode": "Read-only"},
        {"Setting": "Disk detection threshold", "Value": f"{config.DISK_THRESHOLD}%", "Mode": "Read-only"},
        {"Setting": "CPU healing threshold", "Value": f"{config.CPU_HEAL_THRESHOLD}%", "Mode": "Read-only"},
        {"Setting": "RAM healing threshold", "Value": f"{config.RAM_HEAL_THRESHOLD}%", "Mode": "Read-only"},
    ], width="stretch", hide_index=True)
    st.markdown("#### Feature flags")
    feature_flags = [
        (name, getattr(config, name)) for name in dir(config)
        if name.startswith(("AUTO_HEAL_", "NETWORK_ALLOW_", "NETWORK_ENABLE_"))
        and isinstance(getattr(config, name), bool)
    ]
    st.dataframe([{"Feature": name, "Enabled": value, "Mode": "Read-only"}
                  for name, value in sorted(feature_flags)], width="stretch", hide_index=True)
    st.markdown("#### Protected and approved processes")
    st.dataframe([{"Process": name, "Policy": "Protected"}
                  for name in sorted(config.PROTECTED_PROCESSES)]
                 + [{"Process": name, "Policy": "Approved graceful close candidate"}
                    for name in sorted(config.APPROVED_CLOSE_APPS)],
                 width="stretch", hide_index=True)
    st.markdown("#### Network and monitoring configuration")
    network_config = [
        ("Configured adapter", network_monitor.NETWORK_ADAPTER_NAME),
        ("Saved Wi-Fi profile", "Configured" if config.NETWORK_WIFI_PROFILE else "Not configured"),
        ("Fallback DNS servers", ", ".join(config.NETWORK_FALLBACK_DNS_SERVERS)),
        ("Probe targets", ", ".join(f"{host}:{port}" for host, port in network_monitor.NETWORK_TEST_TARGETS)),
        ("Probe timeout", f"{network_monitor.NETWORK_PROBE_TIMEOUT}s"),
        ("DNS test hosts", ", ".join(network_monitor.NETWORK_DNS_TEST_HOSTS)),
        ("DNS timeout", f"{network_monitor.NETWORK_DNS_TIMEOUT}s"),
        ("Latency warning threshold", f"{network_monitor.NETWORK_LATENCY_THRESHOLD_MS} ms"),
        ("Packet loss warning threshold", f"{network_monitor.NETWORK_PACKET_LOSS_THRESHOLD}%"),
    ]
    st.dataframe([{"Setting": name, "Value": value or "Not configured", "Mode": "Read-only"}
                  for name, value in network_config], width="stretch", hide_index=True)

if active_page == "OS Repairs":
    st.subheader("OS Repairs")
    st.caption("Windows findings and repair proposals from the existing monitoring and approval-gated healing workflow.")
    if st.button("Scan OS health", key="scan_os_health", type="primary"):
        progress_status = st.status("Starting OS health scan…", expanded=True)
        completed_sections = [0]

        def update_os_scan_progress(section, state, elapsed):
            completed_sections[0] += 1
            result_label = {"failed": "unavailable", "partial": "partially read"}.get(state, "read")
            progress_status.update(
                label=f"{result_label.title()} {section.replace('_', ' ')} in {elapsed:.1f}s "
                      f"({completed_sections[0]} sections complete)…",
                state="running",
            )

        try:
            st.session_state.os_repair_scan = collect_os_repair_scan(
                precollected=recent_os_scan_inputs(st.session_state.get("snapshot")),
                progress=update_os_scan_progress,
            )
            scan_timing = (st.session_state.os_repair_scan.get("report") or {}).get("timings") or {}
            scan_errors = (st.session_state.os_repair_scan.get("report") or {}).get("errors") or []
            progress_status.update(
                label=(f"OS scan finished in {scan_timing.get('wall_seconds', 0):.1f}s"
                       + ("; some diagnostics are unavailable." if scan_errors else ".")),
                state="complete",
            )
            st.session_state.pop("unified_ai_diagnosis", None)
        except Exception as error:
            progress_status.update(label=f"OS scan failed ({type(error).__name__}).", state="error")
            st.warning("The previous OS scan remains available.")

    scan = st.session_state.get("os_repair_scan") or {}
    issues = scan.get("issues") or []
    proposals = scan.get("proposals") or []
    os_execution_history = list(st.session_state.get("os_ai_execution_history") or [])
    known_execution_ids = {item.get("approval_binding_id") for item in os_execution_history
                           if isinstance(item, dict) and item.get("approval_binding_id")}
    for history_record in history:
        details = (history_record.get("agent_details") or {}) if isinstance(history_record, dict) else {}
        persisted = details.get("os_ai_execution") if isinstance(details, dict) else None
        if not isinstance(persisted, dict):
            continue
        persisted = {**persisted, "timestamp": history_record.get("timestamp") or persisted.get("timestamp")}
        identity = persisted.get("approval_binding_id")
        if not identity or identity not in known_execution_ids:
            os_execution_history.append(persisted)
            if identity:
                known_execution_ids.add(identity)
    if os_execution_history:
        execution_labels = {
            "completed_and_verified": "Repair completed and verified",
            "attempted_failed": "Repair attempted but failed",
            "blocked_before_execution": "Repair blocked before execution",
            "already_resolved_no_action": "Issue already resolved; no action needed",
            "execution_verification_inconclusive": "Execution completed; verification inconclusive",
        }
        st.markdown("### AI-approved OS repair history")
        st.dataframe([{
            "Time": item.get("timestamp"), "Issue": item.get("issue"),
            "Target": json.dumps(item.get("target"), ensure_ascii=False, default=str),
            "Action": item.get("action"), "Approval": item.get("approval_status"),
            "Execution": execution_labels.get(item.get("status"), item.get("status")),
            "Attempted": item.get("execution_attempted"),
            "Verification": item.get("verification_result"),
        } for item in reversed(os_execution_history[-20:])], width="stretch", hide_index=True)
        for index, item in enumerate(reversed(os_execution_history[-10:])):
            with st.expander(f"{item.get('timestamp')} · {item.get('action')} · {execution_labels.get(item.get('status'), item.get('status'))}"):
                st.write("Failure / result reason:", item.get("reason") or "No failure reason recorded.")
                execution_result = item.get("execution_result") or {}
                if execution_result:
                    st.write("Deterministic executor status:", execution_result.get("status") or "Unavailable")
                    st.write("Executor reason:", execution_result.get("reason") or execution_result.get("message") or "No additional reason recorded.")
                st.write("Before:", item.get("before_state") or "Unavailable")
                st.write("After:", item.get("after_state") or "Unavailable")
                st.write("Verification:", item.get("verification_result") or "inconclusive")
                if item.get("verification_evidence"):
                    st.write("Verification evidence:", item["verification_evidence"])
    os_ai_cache = st.session_state.setdefault("os_ai_investigation_cache", {})
    os_ai_cache = prune_os_ai_cache(os_ai_cache, scan, issues)
    st.session_state["os_ai_investigation_cache"] = os_ai_cache
    st.session_state["os_ai_scan_generation"] = os_scan_generation(scan)
    unified_issues = build_unified_issue_register(scan, history) if scan.get("report") else []
    proposal_assignments = assign_os_proposals(issues, proposals)
    disk_health = (scan.get("report") or {}).get("disk_health") or {}
    restore_health = (scan.get("report") or {}).get("restore_health") or {}
    health_report = scan.get("report") or {}
    update_health = health_report.get("windows_update") or {}
    activation_health = health_report.get("activation") or {}
    update_activation_findings = [item for item in issues
                                  if item.get("category") in {"Windows Update", "Windows activation"}]
    unified_bucket_by_state = {
        (item.get("category"), item.get("affected_component"), item.get("current_status")): item.get("finding_bucket")
        for item in unified_issues
    }
    repairable_indices = set(proposal_assignments)
    repairable_findings = [
        (index, finding) for index, finding in enumerate(issues)
        if index in repairable_indices
        and unified_bucket_by_state.get((
            finding.get("category"), finding.get("target"), finding.get("status")
        ), "repairable_active") == "repairable_active"
    ]
    not_repairable_findings = [
        (index, finding) for index, finding in enumerate(issues)
        if index not in repairable_indices and (
            unified_bucket_by_state.get((
                finding.get("category"), finding.get("target"), finding.get("status")
            )) in {"manual_recovery", "active"}
            or (finding.get("category"), finding.get("target"), finding.get("status")) not in unified_bucket_by_state
            and finding.get("category") not in {"Event log", "Restart & Crash"}
            and str(finding.get("severity") or "").casefold() != "information"
            and not any(word in str(finding.get("status") or "").casefold()
                        for word in ("historical", "unavailable", "unknown"))
        )
    ]
    repairable_device_findings = [
        pair for pair in repairable_findings if pair[1].get("category") == "Device"
    ]
    repairable_non_device_findings = [
        pair for pair in repairable_findings
        if pair[1].get("category") not in {"Device", "Disk cleanup"}
        and not pair[1].get("stopped_candidate")
    ]
    safe_cleanup_findings = [
        pair for pair in repairable_findings if pair[1].get("category") == "Disk cleanup"
    ]
    stopped_service_findings = [
        (index, finding) for index, finding in enumerate(issues)
        if finding.get("category") == "Windows service" and finding.get("stopped_candidate")
    ]
    manual_device_findings = [
        pair for pair in not_repairable_findings if pair[1].get("category") == "Device"
    ]
    security_findings = [
        pair for pair in not_repairable_findings if pair[1].get("category") == "TPM & BitLocker"
    ]
    other_diagnosis_findings = [
        pair for pair in not_repairable_findings
        if pair[1].get("category") not in {"Device", "TPM & BitLocker", "Disk & Restore Health",
                                           "Windows Update", "Windows activation"}
        and not pair[1].get("stopped_candidate")
    ]
    totals = summarize_unified_issues(unified_issues)
    summary_cols = st.columns(6)
    summary_cols[0].metric("Active issues", totals["active_issues"])
    summary_cols[1].metric("Repairable active", totals["repairable_active"])
    summary_cols[2].metric("Manual recovery", totals["manual_recovery"])
    summary_cols[3].metric("Historical", totals["historical"])
    summary_cols[4].metric("Informational", totals["informational"])
    summary_cols[5].metric("Monitoring limits", totals["monitoring_limitation"])
    st.caption(f"Counts cover {totals['total']} deduplicated issue-register records. Repairable and manual counts are subsets of active issues.")

    with st.expander(f"Complete raw finding list ({len(issues)} scan records)", expanded=False):
        if issues:
            for index, finding in enumerate(issues):
                render_os_finding(finding, proposal_assignments.get(index),
                                  render_id=f"raw-{index}")
        else:
            st.caption("The scan has not returned any finding records.")

    with st.expander("Unified issue register", expanded=False):
        active_count = totals["active_issues"]
        historical_count = totals["historical"]
        unknown_count = totals["monitoring_limitation"]
        count_cols = st.columns(3)
        count_cols[0].metric("Active / unresolved", active_count)
        count_cols[1].metric("Historical", historical_count)
        count_cols[2].metric("Unknown / unavailable", unknown_count)
        if st.button("Ask AI to explain current findings", key="unified_ai_diagnosis",
                      disabled=not bool(unified_issues)):
            with st.spinner("Preparing evidence-only explanations. No repair will run."):
                st.session_state.unified_ai_diagnosis = diagnose_unified_issues(unified_issues)
        render_unified_issue_register(
            st, unified_issues, st.session_state.get("unified_ai_diagnosis")
        )

    if scan.get("errors"):
        with st.expander("Monitoring limitations", expanded=False):
            for message in scan["errors"]:
                st.caption(str(message))

    report_timings = (scan.get("report") or {}).get("timings") or {}
    if report_timings:
        st.caption(
            f"Last scan: {report_timings.get('wall_seconds', 0):.1f}s wall time · "
            f"{report_timings.get('max_workers', 1)} bounded collectors."
        )
        group_timings = report_timings.get("groups") or {}
        if group_timings:
            with st.expander("OS scan timing by diagnostic section", expanded=False):
                st.dataframe([{"Section": name.replace("_", " ").title(),
                               "Seconds": round(value, 3)}
                              for name, value in group_timings.items()],
                             width="stretch", hide_index=True)

    st.markdown("### Windows Update & Activation")
    activation_status = activation_health.get("status") or "unavailable"
    update_status = update_health.get("pending_updates_status") or "unavailable"
    update_cols = st.columns(3)
    update_cols[0].metric("Activation", activation_status.replace("_", " ").title())
    update_cols[1].metric("Pending updates", update_health.get("pending_updates")
                          if update_status == "available" else "Unavailable")
    update_cols[2].metric("Update check", update_status.replace("_", " ").title())
    if update_health.get("last_update"):
        last_update = update_health["last_update"]
        st.caption(f"Latest successful update record: {last_update.get('title') or last_update.get('update_id') or last_update.get('hotfix_id') or 'Identifier unavailable'} · {last_update.get('timestamp') or last_update.get('installed_on') or 'time unavailable'}")
    if update_health.get("recent_activity"):
        with st.expander("Recent Windows Update history", expanded=False):
            st.dataframe([{
                "Date": item.get("timestamp") or "Unavailable",
                "Update": item.get("title") or ", ".join(item.get("kb_ids") or []) or item.get("update_id") or "Unavailable",
                "Event": item.get("event_id") or "History",
                "Result": item.get("result_code") or item.get("level") or "Unavailable",
                "Error": item.get("error_code") or "None recorded",
            } for item in update_health["recent_activity"][:20] if isinstance(item, dict)],
                width="stretch", hide_index=True)
    if activation_health.get("error_code"):
        st.caption(f"Windows licensing status code: {activation_health['error_code']}")
    if update_activation_findings:
        for index, finding in enumerate(update_activation_findings):
            render_os_finding(finding, render_id=f"update-activation-{index}")
    elif update_status != "available" or activation_status in {"unavailable", "permission_denied"}:
        st.info("No failure is confirmed, but at least one monitoring check is unavailable; the system is not assumed healthy.")
    else:
        st.success("No current Windows Update or activation issue was reported by the available checks.")

    st.markdown("### Disk & Restore Health")
    volumes = disk_health.get("volumes") or []
    if volumes:
        st.dataframe([
            {"Volume": item.get("drive_letter") or "Unavailable",
             "Label": item.get("volume_label") or "",
             "Filesystem": item.get("filesystem") or "Unavailable",
             "Capacity": f"{item['total_bytes'] / (1024 ** 3):.2f} GB" if isinstance(item.get("total_bytes"), (int, float)) else "Unavailable",
             "Free": f"{item['free_bytes'] / (1024 ** 3):.2f} GB ({item['free_percent']}%)" if isinstance(item.get("free_bytes"), (int, float)) and item.get("free_percent") is not None else "Unavailable",
             "Volume status": item.get("status") or "Unavailable"}
            for item in volumes if isinstance(item, dict)
        ], width="stretch", hide_index=True)
    else:
        st.caption("Logical disk capacity information is unavailable.")

    physical_disks = disk_health.get("physical_disks") or []
    if disk_health.get("summary", {}).get("physical_health_available") and physical_disks:
        st.markdown("**Physical disk health indicators**")
        st.dataframe([
            {"Disk": item.get("name") or "Unnamed disk",
             "Media": item.get("media_type") or "Unavailable",
             "Health": item.get("health_status") or "Unavailable",
             "Operational status": item.get("operational_status") or "Unavailable"}
            for item in physical_disks if isinstance(item, dict)
        ], width="stretch", hide_index=True)
    else:
        st.caption("Physical disk / SMART-style health indicators are unavailable from Windows for this scan; no healthy status is assumed.")

    shadow_storage = restore_health.get("shadow_storage") or []
    if shadow_storage:
        st.markdown("**Volume Shadow Copy storage**")
        st.dataframe([
            {"Source volume": item.get("source_volume") or "Unavailable",
             "Used": f"{item['used_bytes'] / (1024 ** 3):.2f} GB" if isinstance(item.get("used_bytes"), (int, float)) else "Unavailable",
             "Maximum": f"{item['max_bytes'] / (1024 ** 3):.2f} GB" if isinstance(item.get("max_bytes"), (int, float)) else "Unavailable",
             "Used %": item.get("utilization_percent") if item.get("utilization_percent") is not None else "Unavailable"}
            for item in shadow_storage if isinstance(item, dict)
        ], width="stretch", hide_index=True)
    else:
        st.caption("Shadow-storage allocation is unavailable; the scan does not infer that VSS is disabled.")
    restore_points = restore_health.get("restore_points") or []
    st.caption(f"System Restore points returned by Windows: {len(restore_points)}" if restore_points else "No restore-point records were returned; this does not establish that System Protection is disabled.")
    if restore_points:
        with st.expander("Recent restore-point evidence", expanded=False):
            for point in restore_points[:10]:
                st.write(f"{point.get('created') or 'Time unavailable'} · {point.get('description') or 'Description unavailable'} · Type {point.get('restore_point_type') if point.get('restore_point_type') is not None else 'Unavailable'}")

    disk_manual_findings = [
        pair for pair in not_repairable_findings if pair[1].get("category") == "Disk & Restore Health"
    ]
    if disk_manual_findings:
        st.markdown("#### Disk and Restore Findings Requiring Review")
        for issue_index, finding in disk_manual_findings:
            render_os_finding(finding, render_id=f"disk-manual-{issue_index}")

    st.markdown("### Safe Temporary-File Cleanup Candidates")
    st.caption("Only eligible files in the approved temporary folder are considered. The preview is read only; cleanup requires explicit approval and repeats safety checks before deleting anything.")
    if safe_cleanup_findings:
        for issue_index, finding in safe_cleanup_findings:
            render_os_finding(finding, proposal_assignments[issue_index],
                              render_id=f"safe-cleanup-{issue_index}")
    else:
        st.caption("No low-space volume with eligible temporary files was found in this scan.")

    st.markdown("### Repairable Issues")
    st.caption("These findings have a supported action in the existing healing workflow. Approval is required before dispatch.")
    if repairable_non_device_findings:
        for issue_index, finding in repairable_non_device_findings:
            render_os_finding(finding, proposal_assignments[issue_index],
                              render_id=f"repairable-{issue_index}")
    else:
        st.caption("No non-device repair proposals in this scan.")

    st.markdown("#### Stopped Services That May Be Normal")
    st.caption("Demand-start services can remain stopped while idle. Starting one is only an option when you confirm it is needed and explicitly approve the action.")
    if stopped_service_findings:
        for issue_index, finding in stopped_service_findings:
            render_os_finding(finding, proposal_assignments.get(issue_index),
                              render_id=f"stopped-service-{issue_index}")
    else:
        st.caption("No stopped optional services were reported.")

    st.markdown("#### Repairable Device Problems")
    st.caption("These devices may use the existing explicitly approved, instance-scoped rescan. Driver packages are never installed by this action.")
    if repairable_device_findings:
        for issue_index, finding in repairable_device_findings:
            render_os_finding(finding, proposal_assignments[issue_index],
                              render_id=f"repairable-device-{issue_index}")
    else:
        st.success("No device problems qualify for the approved rescan policy.")

    st.markdown("### Active Issues Requiring Manual Recovery")
    st.caption("Historical and informational records are counted separately above and remain available in the complete finding list.")
    if manual_device_findings:
        st.markdown("#### Manual Driver Recovery")
        st.caption("AutoHeal does not install, remove, or update drivers. Check the exact device and Windows version on the official PC manufacturer's support page.")
        for issue_index, finding in manual_device_findings:
            render_os_finding(finding, render_id=f"manual-device-{issue_index}")
    if security_findings:
        st.markdown("#### TPM & BitLocker Manual Review")
        st.caption("Security state is read only here. AutoHeal does not reset TPM, change protectors, or alter encryption.")
        for issue_index, finding in security_findings:
            render_os_finding(finding, render_id=f"security-{issue_index}")
    if other_diagnosis_findings:
        st.markdown("#### Other Diagnosis-Only Findings")
        for issue_index, finding in other_diagnosis_findings:
            render_os_finding(finding, render_id=f"other-diagnosis-{issue_index}")
    if not not_repairable_findings:
        st.success("No diagnosis-only findings were reported in this scan.")

    os_history = []
    os_actions = {"start_windows_service", "rescan_windows_device", "flush_dns", "restart_approved_app", "temp_cleanup"}
    for entry in reversed(history):
        details = entry.get("agent_details") or {}
        outcome = details.get("repair_result") or {}
        for repair in entry.get("repair_results", []) or []:
            if repair.get("action") not in os_actions and not str(repair.get("issue", "")).startswith("Windows "):
                continue
            os_history.append({
                "timestamp": entry.get("timestamp", "Unavailable"),
                "issue": repair.get("issue", "Windows OS issue"),
                "action": repair.get("action", "Unavailable"),
                "execution": repair.get("status", outcome.get("status", "unknown")),
                "verification": outcome.get("verification_outcome")
                    or outcome.get("verification_status")
                    or (outcome.get("verification") or {}).get("status")
                    or "Unavailable",
                "reason": repair.get("reason") or outcome.get("reason", "No reason recorded."),
            })
    if os_history:
        st.markdown("#### OS repair history")
        for item in os_history[:20]:
            with st.expander(f"{item['timestamp']} · {item['action']} · {item['execution']}", expanded=False):
                st.markdown(f"**Issue:** {item['issue']}")
                st.markdown(f"**Verification:** {item['verification']}")
                st.write(item["reason"])

if active_page == "History & Logs":
    st.subheader("History & Logs")
    history_records = read_history()
    history_rows = []
    for record_index, record in enumerate(history_records):
        if not isinstance(record, dict):
            continue
        repairs = record.get("repair_results") or []
        if not repairs:
            repairs = [None]
        for repair in repairs:
            repair = repair if isinstance(repair, dict) else {}
            issue = repair.get("issue") or ", ".join(map(str, record.get("detected_issues") or [])) or "System record"
            category = repair.get("subsystem") or record.get("subsystem")
            if not category:
                lowered = str(issue).casefold()
                category = ("OS" if lowered.startswith("windows") else
                            "Network" if "network" in lowered else
                            "RAM" if "ram" in lowered or "memory" in lowered else
                            "CPU" if "cpu" in lowered else "System")
            explanation = build_healing_history_explanation(repair, record) if repair else None
            timestamp = (explanation or {}).get("timestamp") or record.get("timestamp") or "Unavailable"
            try:
                parsed_timestamp = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                parsed_timestamp = None
            outcome = (record.get("agent_details") or {}).get("repair_result") or {}
            history_rows.append({
                "record_index": record_index, "record": record, "repair": repair,
                "explanation": explanation, "timestamp": str(timestamp),
                "parsed_timestamp": parsed_timestamp, "category": str(category),
                "issue": str(issue),
                "action": repair.get("action") or "Investigation / monitoring",
                "status": (explanation or {}).get("status") or repair.get("status")
                    or outcome.get("status") or "recorded",
                "verification": (explanation or {}).get("verification")
                    or outcome.get("verification_outcome") or outcome.get("verification_status")
                    or "Not recorded",
            })

    filter_cols = st.columns([2, 1, 1])
    search_text = filter_cols[0].text_input("Search history", key="history_search")
    categories = sorted({item["category"] for item in history_rows})
    category_filter = filter_cols[1].selectbox(
        "Category", ["All"] + categories, key="history_category_filter",
    )
    statuses = sorted({str(item["status"]) for item in history_rows})
    status_filter = filter_cols[2].selectbox(
        "Execution status", ["All"] + statuses, key="history_status_filter",
    )
    dated_rows = [item for item in history_rows if item["parsed_timestamp"]]
    if dated_rows:
        min_day = min(item["parsed_timestamp"].date() for item in dated_rows)
        max_day = max(item["parsed_timestamp"].date() for item in dated_rows)
        date_filter = st.date_input(
            "Date range", value=(min_day, max_day), min_value=min_day,
            max_value=max_day, key="history_date_filter",
        )
    else:
        date_filter = None
        st.caption("Date filtering is unavailable because records have no parseable timestamps.")

    visible_history = []
    for item in history_rows:
        searchable = json.dumps(item["record"], ensure_ascii=False, default=str).casefold()
        if search_text and search_text.casefold() not in searchable:
            continue
        if category_filter != "All" and item["category"] != category_filter:
            continue
        if status_filter != "All" and str(item["status"]) != status_filter:
            continue
        if isinstance(date_filter, tuple) and len(date_filter) == 2:
            if not item["parsed_timestamp"]:
                continue
            if not date_filter[0] <= item["parsed_timestamp"].date() <= date_filter[1]:
                continue
        visible_history.append(item)

    st.caption(f"Showing {len(visible_history)} of {len(history_rows)} stored records. History is read-only.")
    export_rows = [{key: item[key] for key in (
        "timestamp", "category", "issue", "action", "status", "verification",
    )} for item in visible_history]
    export_cols = st.columns(2)
    export_cols[0].download_button(
        "Export filtered CSV", data=build_history_csv(export_rows),
        file_name="autoheal_history.csv", mime="text/csv", key="history_export_csv",
    )
    export_cols[1].download_button(
        "Export filtered JSON",
        data=json.dumps(export_rows, ensure_ascii=False, indent=2, default=str),
        file_name="autoheal_history.json", mime="application/json", key="history_export_json",
    )

    if not visible_history:
        st.info("No history records match these filters.")
    for item in reversed(visible_history):
        title = f"{item['timestamp']} · {item['category']} · {item['status']} · {item['issue']}"
        with st.expander(title, expanded=False):
            explanation = item["explanation"]
            if explanation:
                if explanation["status"] == "completed" and explanation["final_outcome"] == "Completed and verified.":
                    st.success("Completed and verified")
                elif explanation["status"] in {"failed", "start_failed", "verification_failed"}:
                    st.error(f"Execution status: {explanation['status'].replace('_', ' ').title()}")
                elif explanation["status"] in {"blocked", "partial", "awaiting_approval", "pending"}:
                    st.warning(f"Execution status: {explanation['status'].replace('_', ' ').title()}")
                else:
                    st.info(f"Execution status: {explanation['status'].replace('_', ' ').title()}")
                st.markdown(f"**Problem:** {explanation['problem']}")
                st.markdown(f"**Action and target:** {explanation['action']}")
                st.markdown(f"**Approval:** {explanation['approval']} · **Execution:** {explanation['execution']}")
                st.markdown(f"**Verification:** {explanation['verification']}")
                st.markdown(f"**Outcome:** {explanation['final_outcome']}")
                if explanation.get("reason"):
                    st.caption(explanation["reason"])
            else:
                st.write(item["record"].get("ai_diagnosis") or "Monitoring or investigation record.")
                st.json(item["record"].get("agent_details") or item["record"])

