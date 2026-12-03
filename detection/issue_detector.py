
from config import CPU_THRESHOLD, RAM_THRESHOLD, DISK_THRESHOLD


def detect_issues(cpu, ram, disk, network=None):

    issues = []

    if cpu > CPU_THRESHOLD:
        issues.append("High CPU Usage")

    if ram > RAM_THRESHOLD:
        issues.append("High RAM Usage")

    if disk > DISK_THRESHOLD:
        issues.append("Low Disk Space")

    # Network details (which test failed) are kept in the network data.
    if network and network.get("problems"):
        issues.append("Network Issue")

    if issues:
        print("\nISSUES DETECTED")

        for issue in issues:
            print("-", issue)

    else:
        print("\nSystem Status: HEALTHY")

    return issues
