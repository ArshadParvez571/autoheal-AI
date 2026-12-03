
import psutil
import time


def analyze_processes():

    processes = []

    # Initialize CPU measurement
    for process in psutil.process_iter():
        try:
            process.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Allow time to measure CPU usage
    time.sleep(1)

    for process in psutil.process_iter(
        ['pid', 'name', 'memory_percent']
    ):

        try:
            info = process.info

            processes.append({
                "pid": info['pid'],
                "name": info['name'],
                "cpu": process.cpu_percent(interval=None),
                "ram": info['memory_percent']
            })

        except (psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess):
            continue

    # Sort by RAM usage
    processes.sort(
        key=lambda x: x["ram"],
        reverse=True
    )

    print("\n===== TOP 5 RAM CONSUMING PROCESSES =====")

    for p in processes[:5]:

        print(
            f"Process: {p['name']} | "
            f"PID: {p['pid']} | "
            f"CPU: {p['cpu']}% | "
            f"RAM: {p['ram']:.2f}%"
        )

    return processes
