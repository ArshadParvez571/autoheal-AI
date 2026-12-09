
import json
import os

from logs.system_logs import LOG_FILE


def view_system_history():

    # Check whether history exists
    if not os.path.exists(LOG_FILE):
        print("No system history found.")
        return

    # Read saved records
    with open(LOG_FILE, "r") as file:
        try:
            logs = json.load(file)
        except json.JSONDecodeError:
            print("System history file is empty or corrupted.")
            return

    if not logs:
        print("No monitoring records available.")
        return

    print("\n===== AUTOHEAL AI SYSTEM HISTORY =====")

    print("Total Monitoring Records:", len(logs))

    # Display latest record
    latest = logs[-1]

    print("\n===== LATEST MONITORING CYCLE =====")

    print("Timestamp:", latest["timestamp"])
    print("CPU Usage:", latest["cpu_usage"], "%")
    print("RAM Usage:", latest["ram_usage"], "%")
    print("Disk Usage:", latest["disk_usage"], "%")

    print("\nDetected Issues:")

    if latest["detected_issues"]:
        for issue in latest["detected_issues"]:
            print("-", issue)
    else:
        print("No issues detected.")

    print("\nRepair Results:")

    for result in latest["repair_results"]:
        print("Issue:", result["issue"])
        print("Status:", result["status"])
        print("Action:", result["action"])

    print("\n=====================================")


if __name__ == "__main__":
    view_system_history()
