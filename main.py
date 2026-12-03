import psutil

print("Top 10 RAM-consuming processes:\n")

processes = []

for p in psutil.process_iter(['pid', 'name', 'memory_percent']):
    try:
        processes.append(p.info)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

processes.sort(
    key=lambda x: x['memory_percent'] or 0,
    reverse=True
)

for p in processes[:10]:
    print(
        p['name'],
        "-",
        round(p['memory_percent'] or 0, 2),
        "%"
    )