from agent.agent_controller import analyze_high_ram

applications = analyze_high_ram()

print("\n===== RAM USAGE BY APPLICATION =====")

for app in applications:
    print(f"\nApplication: {app['name']}")
    print(f"Total RAM: {app['total_ram']}%")
    print(f"Process count: {app['process_count']}")

    for process in app["processes"]:
        print(
            f"  PID: {process['pid']} | "
            f"RAM: {process['ram']}%"
        )