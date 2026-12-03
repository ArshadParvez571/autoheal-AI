"""
Manual network test for AutoHeal AI.

    python test_network.py           -> only MEASURES the network (changes nothing)
    python test_network.py --heal    -> also runs the repair sequence (asks first)

Run it from the project folder. For the repair steps that need
administrator rights, open your terminal as administrator.
"""

import json
import sys

from monitoring.network_monitor import check_network


def show(title, network):
    print("\n=====", title, "=====")
    print("Internet reachable:", network["internet_reachable"])
    print("DNS working:       ", network["dns_working"])
    print("Latency:           ", network["latency_ms"], "ms")
    print("Packet loss:       ", network["packet_loss_pct"], "%")
    print("Adapters:          ", [
        a["name"] + (" (virtual)" if a["virtual"] else "")
        for a in network["active_adapters"]
    ])
    print("Adapter states:    ", network["adapter_states"])
    print("Wi-Fi radio:       ", network["wifi_radio"])
    print("Problems:          ", network["problems"] or "none")


network = check_network()
show("NETWORK NOW", network)

if "--heal" in sys.argv:

    from healing.network_repair import heal_network

    if not network["problems"]:
        print("\nThe network is healthy. Nothing to repair.")

    elif input("\nRun the network repair steps now? Type YES: ") == "YES":

        result = heal_network()

        print("\nStatus:", result["status"])
        print("Administrator:", result.get("is_admin"))

        for step in result.get("steps", []):
            print(f"- {step['step']}: {step['status']} | {step.get('detail')}")

        print("\n", result.get("message", result.get("reason")))
        print(json.dumps(result.get("problems_after"), indent=2))

    else:
        print("Cancelled. Nothing was changed.")
