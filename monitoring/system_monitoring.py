
import psutil
import sys
import os


# Access the main project folder
sys.path.append(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)

# Import project modules
from config import TEST_MODE,AUTO_HEAL_BRAVE_ENABLED
from detection.issue_detector import detect_issues
from monitoring.process_analyzer import analyze_processes
from monitoring.network_monitor import check_network
from monitoring.system_drive import system_drive_root
from healing.auto_repair import repair_issues
from healing.network_reporting import print_network_healing_report
from logs.system_logs import save_system_log
from agent.agent_controller import run_agent
from healing import safety_gate
from healing.outcome_analysis import analyze_outcome
def collect_system_metrics():
    return {
        "cpu": psutil.cpu_percent(interval=1),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage(system_drive_root()).percent
    }



def console_diagnosis(agent_result):
    """Diagnosis text for the history log, taken from the agent's own assessment.

    The agent already investigates and writes an assessment (or an offline
    fallback message), so no separate AI diagnosis request is sent.
    """
    if not isinstance(agent_result, dict):
        return "AI diagnosis unavailable: the agent returned no result."
    assessment = agent_result.get("ai_assessment")
    if isinstance(assessment, str) and assessment.strip():
        return assessment.strip()
    error = agent_result.get("error")
    if error:
        return f"AI diagnosis unavailable: {str(error)[:200]}"
    return "The agent returned no assessment. Review the healing decisions below."


def monitor_system():

    # STEP 1: Collect system information
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage(system_drive_root()).percent

    print("\n===== AUTOHEAL AI =====")
    print("CPU Usage:", cpu, "%")
    print("RAM Usage:", ram, "%")
    print("Disk Usage:", disk, "%")
    print("=======================")

    # STEP 1b: Check network health
    try:
        network = check_network()

    except Exception as error:
        network = None
        print("\n[WARNING] Network check failed:", type(error).__name__)

    if network:
        print("\n===== NETWORK STATUS =====")
        print("Internet reachable:", network["internet_reachable"])
        print("DNS working:", network["dns_working"])
        print("Latency:", network["latency_ms"], "ms")
        print("Packet loss:", network["packet_loss_pct"], "%")

        for problem in network["problems"]:
            print("-", problem)

        print("==========================")

    # STEP 2: Detect issues
    issues = detect_issues(cpu, ram, disk, network)

    diagnosis = "No issues detected."
    repair_results = []
    agent_result = None
    agent_details = None
    processes = []

    if issues:

        # STEP 3: Investigate system issues
        print("\nInvestigating system issues...")
        processes = analyze_processes()

        # STEP 4-5: Run AI agent. Its own assessment is the diagnosis, so no
        # separate diagnose_system() request is sent (that was a duplicate).
        print("\n===== AUTOHEAL AGENT STARTED =====")

        if TEST_MODE:
            print("\n[TEST MODE] Skipping LLM agent.")
            agent_result = {
                "healing_decision": {
                    "selected_action": "manual_review",
                    "reason": "Simulated decision for testing.",
                    "risk_level": "low",
                    "requires_approval": True
                },
                "repair_result": {
                    "status": "test_mode",
                    "message": "No repair was executed."
                }
            }

        else:
            try:
                agent_result = run_agent({
                    "cpu": cpu,
                    "ram": ram,
                    "disk": disk,
                    "issues": issues,
                    "processes": processes[:10],
                    "network": network
                })
            except Exception as error:
                print(
                    "\n[WARNING] AI agent failed:",
                    type(error).__name__
                )
                agent_result = {
                    "type": "error",
                    "error": f"{type(error).__name__}: {str(error)[:200]}",
                    "investigations": [],
                    "healing_decision": {
                        "selected_action": "manual_review",
                        "reason": "AI agent failed. No repair was executed.",
                        "risk_level": "high",
                        "requires_approval": True
                    },
                    "repair_result": None
                }
        if TEST_MODE:
            diagnosis = (
                "TEST DIAGNOSIS: High RAM usage detected. "
                "Brave processes are contributing to memory usage."
            )
        else:
            diagnosis = console_diagnosis(agent_result)

        print("\n===== AI ASSESSMENT =====")
        print(diagnosis)

        print("\n===== AI INVESTIGATION RESULTS =====")

        for item in agent_result.get("investigations", []):
            print("\nTool:", item["tool"])
            print("Result:", item["result"])

        # One entry per repair decided by the agent
        repairs = agent_result.get("repairs")

        if repairs is None:
            # Simple result shape (TEST MODE or agent failure)
            repairs = [{
                "decision": agent_result.get("healing_decision"),
                "repair_result": agent_result.get("repair_result")
            }]

        print("\n===== AI HEALING DECISIONS =====")

        for item in repairs:
            print(item["decision"])

        print("\n===== REPAIR RESULTS =====")

        repair_results = []

        for item in repairs:

            decision = item["decision"] or {}
            repair_result = item["repair_result"]

            if not repair_result:
                continue

            print("\nAction:", decision.get("selected_action"))
            print(repair_result)

            if (
                repair_result.get("status") == "completed"
                and "old_priority" in repair_result
            ):

                print("\n===== CPU PRIORITY CHANGE REPORT =====")
                print("Application:", repair_result.get("process"))
                print("Process ID:", repair_result.get("pid"))
                print("Previous Priority:", repair_result.get("old_priority"))
                print("New Priority:", repair_result.get("new_priority"))
                print("Result:", repair_result.get("message"))

                cpu_check = repair_result.get("cpu_verification")

                if cpu_check:
                    print("\n----- CPU BEFORE vs AFTER -----")
                    print(
                        "Process CPU:",
                        repair_result.get("process_cpu_before"), "% ->",
                        repair_result.get("process_cpu_after"), "%"
                    )
                    print(
                        "System CPU: ",
                        repair_result.get("system_cpu_before"), "% ->",
                        repair_result.get("system_cpu_after"), "%"
                    )
                    print("Verification:", cpu_check.get("status"))
                    print(cpu_check.get("message"))
                    print(
                        "(Process CPU: 100% = one full core; this PC has",
                        repair_result.get("cpu_cores"), "cores.)"
                    )

            if repair_result.get("action") == "network_heal":
                print_network_healing_report(repair_result)

            repair_results.append({
                "issue": decision.get("issue") or ", ".join(issues),
                "status": repair_result.get("status", "unknown"),
                "action": decision.get("selected_action", "Unknown"),
                "diagnosis": decision.get("root_cause") or decision.get("reason"),
                "approval_result": repair_result.get("approval_result") or (
                    "awaiting_approval" if repair_result.get("status") == "awaiting_approval" else None
                ),
                "approval_request": decision.get("approval_request") or repair_result.get("approval_request"),
                "execution_attempted": repair_result.get(
                    "execution_attempted", repair_result.get("attempted")
                ),
                "verification_outcome": repair_result.get("verification_outcome") or (
                    "verified" if repair_result.get("network_recovered") is True
                    else "not_verified" if repair_result.get("network_recovered") is False
                    else (repair_result.get("verification") or {}).get("status")
                ),
                "reason": repair_result.get(
                    "message",
                    repair_result.get("reason", "No details available.")
                ),
                # Measured outcome (command success alone is never recovery)
                "outcome_analysis": analyze_outcome(
                    decision.get("selected_action"), repair_result
                ),
                # Python pre-flight checklist for the decision (can only block)
                "safety_gate": safety_gate.evaluate(
                    decision, domain="console", validated=True
                ),
            })

        if not repair_results:
            print("No repair was executed by the AI agent.")

        # STEP 7: Repair summary
        print("\n===== REPAIR SUMMARY =====")

        for result in repair_results:
            print("Issue:", result["issue"])
            print("Status:", result["status"])
            print("Action:", result["action"])
            print("Outcome:", result["outcome_analysis"]["outcome"])
            if not result["safety_gate"]["passed"] and result["safety_gate"]["repair"]:
                print("Safety gate:", "; ".join(result["safety_gate"]["blocked_reasons"]))
            print("Reason:", result["reason"])

        print("==========================")

        # Evidence saved to the history file for auditing
        agent_details = {
            "healing_decision": agent_result.get("healing_decision"),
            "investigations": agent_result.get("investigations", []),
            "ai_assessment": agent_result.get("ai_assessment"),
            "repair_result": agent_result.get("repair_result"),
            "network": network,
            "healing_decisions": agent_result.get("healing_decisions"),
            "repairs": agent_result.get("repairs"),
            "error": agent_result.get("error")
        }

    else:
        print("\nNo issues found. System is operating normally.")

    # STEP 8: Save monitoring history
    save_system_log(
        cpu,
        ram,
        disk,
        issues,
        diagnosis,
        repair_results,
        agent_details
    )

    return issues


# Start monitoring
if __name__ == "__main__":
    monitor_system()
