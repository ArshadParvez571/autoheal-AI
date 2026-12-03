"""Evidence-based network and Wi-Fi diagnosis for the dashboard."""

from collections import defaultdict

from config import NETWORK_LATENCY_THRESHOLD_MS, NETWORK_PACKET_LOSS_THRESHOLD


_WLAN_EVENT_IDS = {8000, 8001, 8002, 8003, 11000, 11001, 11002, 11003, 11004, 11005}


def diagnose_network(network, events=None):
    """Summarize current connectivity layers and historical WLAN/adapter events."""
    network = network if isinstance(network, dict) else {}
    adapters = [item for item in (network.get("adapter_states") or []) if isinstance(item, dict)]
    physical_up = [item for item in adapters if item.get("physical") is True and item.get("status") == "Up"]
    active = [item for item in (network.get("active_adapters") or []) if isinstance(item, dict)]
    diagnoses = []
    internet, dns = network.get("internet_reachable"), network.get("dns_working")
    if not physical_up and not active:
        diagnoses.append({"status": "Local adapter connection unavailable",
                          "explanation": "No active physical adapter or active interface was identified. Check the cable, Wi-Fi radio, or adapter connection."})
    elif network.get("gateway_reachable") is False and internet is False:
        diagnoses.append({"status": "Local gateway did not respond to ICMP",
                          "explanation": "The default gateway did not answer a bounded ping. Some networks block ping, so this result alone does not prove the router is disconnected."})
    elif internet is False:
        diagnoses.append({"status": "Internet reachability failure",
                          "explanation": "TCP probes to the configured external targets failed. The local network may still be connected; the router, upstream network, or internet provider may need review."})
    if internet is True and dns is False:
        diagnoses.append({"status": "DNS resolution failure",
                          "explanation": "External IP connectivity succeeded while hostname lookup failed, so the evidence points to DNS rather than a total internet outage."})
    loss = network.get("packet_loss_pct")
    if isinstance(loss, (int, float)) and loss >= NETWORK_PACKET_LOSS_THRESHOLD:
        diagnoses.append({"status": "Packet loss",
                          "explanation": f"{loss}% of measured probes were lost among targets that answered at least once. Interference, congestion, or an upstream problem are possible; this does not identify a faulty adapter."})
    latency = network.get("latency_ms")
    if isinstance(latency, (int, float)) and latency > NETWORK_LATENCY_THRESHOLD_MS:
        diagnoses.append({"status": "High latency",
                          "explanation": f"Average probe latency was {latency} ms, above the configured {NETWORK_LATENCY_THRESHOLD_MS} ms threshold."})
    if not diagnoses and internet is True and dns is True:
        diagnoses.append({"status": "Connectivity checks passed",
                          "explanation": "Internet and DNS checks passed in this scan."})
    if not diagnoses:
        diagnoses.append({"status": "Insufficient network evidence",
                          "explanation": "One or more measurements were unavailable, so the current network condition cannot be classified confidently."})

    records = []
    seen = set()
    for event in events or []:
        if not isinstance(event, dict):
            continue
        source = str(event.get("source") or "")
        key_source = source.casefold()
        event_id = event.get("event_id")
        try:
            normalized_id = int(event_id)
        except (TypeError, ValueError):
            normalized_id = None
        provider_match = "wlan-autoconfig" in key_source or "rtwlan" in key_source or "realtek" in key_source
        severity = str(event.get("severity") or "").casefold()
        if not provider_match or not (severity in {"critical", "error", "warning"}
                                      or normalized_id in _WLAN_EVENT_IDS):
            continue
        key = (event.get("timestamp"), source, normalized_id, event.get("message"))
        if key in seen:
            continue
        seen.add(key)
        records.append({**event, "event_id": normalized_id})
    grouped = defaultdict(list)
    for event in records:
        grouped[(event.get("source"), event.get("event_id"))].append(event)
    history = []
    for (source, event_id), items in grouped.items():
        items.sort(key=lambda item: str(item.get("timestamp") or ""))
        message_text = " ".join(str(item.get("message") or "") for item in items).casefold()
        named_adapters = [item for item in adapters if item.get("name") and
                          str(item["name"]).casefold() in message_text]
        history.append({"source": source, "event_id": event_id,
                        "occurrences": len(items), "first_timestamp": items[0].get("timestamp"),
                        "latest_timestamp": items[-1].get("timestamp"),
                        "records": items,
                        "adapter_correlation": (
                            f"Event text names {named_adapters[0].get('name')}, currently {named_adapters[0].get('status') or 'status unavailable'}; the event is historical and does not prove it caused the current state."
                            if len(named_adapters) == 1 else
                            "No single current adapter is named unambiguously in this event text."
                        ),
                        "classification": "Historical event evidence; not proof of a current adapter fault."})
    history.sort(key=lambda item: str(item.get("latest_timestamp") or ""), reverse=True)
    return {"diagnoses": diagnoses, "wifi_event_history": history,
            "wifi_event_count": len(records)}

