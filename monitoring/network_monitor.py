"""
Network health checks for AutoHeal AI.

Uses short TCP connections and DNS lookups, so it needs no administrator
rights and does not depend on the language of Windows' ping output.
Nothing in this file changes the system: it only measures.
"""

import json
import ipaddress
import platform
import random
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psutil

from config import (
    NETWORK_ADAPTER_NAME,
    NETWORK_TEST_TARGETS,
    NETWORK_PROBES_PER_TARGET,
    NETWORK_PROBE_TIMEOUT,
    NETWORK_DNS_TEST_HOSTS,
    NETWORK_DNS_TIMEOUT,
    NETWORK_LATENCY_THRESHOLD_MS,
    NETWORK_PACKET_LOSS_THRESHOLD
)


# Adapters whose name contains one of these are treated as virtual
# (VPN, virtual machines, Docker, Bluetooth...) and are never restarted.
VIRTUAL_ADAPTER_HINTS = (
    "vethernet",
    "virtualbox",
    "vmware",
    "hyper-v",
    "loopback",
    "bluetooth",
    "wsl",
    "docker",
    "tailscale",
    "zerotier",
    "vpn",
    "tap-",
    "pseudo"
)


def tcp_probe(host, port, timeout):
    """One TCP connection attempt. Returns (success, milliseconds)."""

    start = time.perf_counter()

    try:
        connection = socket.create_connection((host, port), timeout=timeout)
        connection.close()

        return True, round((time.perf_counter() - start) * 1000, 1)

    except OSError:
        return False, None


def dns_probe(hostname, timeout):
    """
    Try to resolve a host name. The lookup runs in a helper thread,
    because Windows can take a long time to give up on a broken DNS.
    """

    outcome = {"ok": False}

    def resolve():
        try:
            socket.getaddrinfo(hostname, 443)
            outcome["ok"] = True
        except OSError:
            pass

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)

    return outcome["ok"]


def is_virtual_adapter(name):
    lowered = name.lower()
    return any(hint in lowered for hint in VIRTUAL_ADAPTER_HINTS)


def get_active_adapters():
    """
    Interfaces that are up, including those without a usable IPv4 address.
    Disabled interfaces are not listed here and are never touched.
    """

    adapters = []

    try:
        stats = psutil.net_if_stats()
        addresses = psutil.net_if_addrs()

    except Exception:
        return adapters

    for name, stat in stats.items():

        if not stat.isup:
            continue

        ipv4_addresses = []
        ipv6_addresses = []
        address_details = []
        for address in addresses.get(name, []):
            value = str(address.address).split("%", 1)[0]
            if address.family == socket.AF_INET and not value.startswith(("127.", "169.254.")):
                ipv4_addresses.append(value)
            elif address.family == getattr(socket, "AF_INET6", -1) and value != "::1" and not value.lower().startswith("fe80:"):
                ipv6_addresses.append(value)
            if address.family in {socket.AF_INET, getattr(socket, "AF_INET6", -1)}:
                address_details.append({"address": value, "netmask": address.netmask,
                                        "broadcast": address.broadcast})

        adapters.append({
            "name": name,
            "ipv4": ipv4_addresses[0] if ipv4_addresses else None,
            "ipv4_addresses": ipv4_addresses,
            "ipv6_addresses": ipv6_addresses,
            "addresses": address_details,
            "status": "Up",
            "physical": None,
            "virtual": is_virtual_adapter(name),
        })

    return adapters


# PowerShell (Windows 10/11) that finds the Wi-Fi radio through the Windows
# radio API. Used by both the read-only check here and the repair step.
WIFI_RADIO_PREFIX = r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($operation, $type) { $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation)); $task.Wait(-1) | Out-Null; $task.Result }
[Windows.Devices.Radios.Radio, Windows.System.Devices, ContentType = WindowsRuntime] | Out-Null
[Windows.Devices.Radios.RadioAccessStatus, Windows.System.Devices, ContentType = WindowsRuntime] | Out-Null
[Windows.Devices.Radios.RadioState, Windows.System.Devices, ContentType = WindowsRuntime] | Out-Null
Await ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus]) | Out-Null
$radios = Await ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]])
$wifi = $radios | Where-Object { $_.Kind -eq 'WiFi' } | Select-Object -First 1
"""


def get_wifi_radio_state():
    """
    State of the Wi-Fi radio (read only):
    "On", "Off" (Wi-Fi toggle or airplane mode), "Disabled" (hardware
    switch or policy), "NoRadio", or None if Windows cannot tell.
    """

    script = (
        "try {\n" + WIFI_RADIO_PREFIX +
        "if ($wifi) { $wifi.State.ToString() } else { 'NoRadio' }\n"
        "} catch { 'Unknown' }"
    )

    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=25,
            creationflags=0x08000000
        )

    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None

    if completed.returncode != 0:
        return None

    state = (completed.stdout or "").strip().splitlines()
    state = state[-1].strip() if state else ""

    return state if state in ("On", "Off", "Disabled", "NoRadio") else None


def get_network_adapter_details():
    """
    Read physical adapter link/IP configuration, without changing it.
    Missing cmdlets and permission failures are returned as limitations.
    """
    if platform.system().lower() != "windows":
        return {"adapters": [], "errors": ["Detailed physical adapter information is supported only on Windows."]}
    script = r"""
$ErrorActionPreference = 'Stop'
$result = @(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object {
    $adapter = $_
    $ip = Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue
    [pscustomobject]@{
        name = $adapter.Name
        status = [string]$adapter.Status
        physical = $true
        interface_index = $adapter.ifIndex
        interface_description = $adapter.InterfaceDescription
        mac_address = $adapter.MacAddress
        link_speed = [string]$adapter.LinkSpeed
        ipv4_addresses = @($ip.IPv4Address | ForEach-Object { $_.IPAddress })
        ipv6_addresses = @($ip.IPv6Address | ForEach-Object { $_.IPAddress })
        ipv4_gateways = @($ip.IPv4DefaultGateway | ForEach-Object { $_.NextHop })
        ipv6_gateways = @($ip.IPv6DefaultGateway | ForEach-Object { $_.NextHop })
        dns_servers = @($ip.DnsServer.ServerAddresses)
    }
})
$result | ConvertTo-Json -Depth 4 -Compress
"""

    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            creationflags=0x08000000
        )

        if completed.returncode != 0 or not completed.stdout.strip():
            detail = (completed.stderr or completed.stdout or "Adapter query returned no data.").strip()
            return {"adapters": [], "errors": [detail[:300]]}

        data = json.loads(completed.stdout)

    except subprocess.TimeoutExpired:
        return {"adapters": [], "errors": ["Physical adapter query timed out."]}
    except PermissionError:
        return {"adapters": [], "errors": ["Permission denied while reading physical adapter details."]}
    except (OSError, ValueError) as error:
        return {"adapters": [], "errors": [f"Physical adapter details unavailable ({type(error).__name__})."]}
    except Exception as error:
        return {"adapters": [], "errors": [f"Physical adapter details unavailable ({type(error).__name__})."]}

    # PowerShell returns a single object (not a list) for one adapter
    if isinstance(data, dict):
        data = [data]

    adapters = []
    for item in data:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        for field in ("ipv4_addresses", "ipv6_addresses", "ipv4_gateways", "ipv6_gateways", "dns_servers"):
            value = item.get(field)
            item[field] = value if isinstance(value, list) else [value] if value else []
        adapters.append(item)
    return {"adapters": adapters, "errors": []}


def get_adapter_states():
    """Compatibility wrapper returning physical adapter name and link state."""
    result = get_network_adapter_details()
    return [{"name": item["name"], "status": item.get("status"), "physical": True}
            for item in result.get("adapters") or []]


def gateway_probe(address, timeout=1.5):
    """Run one bounded ICMP probe to a validated default-gateway address."""
    try:
        address = str(ipaddress.ip_address(address))
    except (TypeError, ValueError):
        return None
    command = (["ping.exe", "-n", "1", "-w", str(int(timeout * 1000)), address]
               if platform.system().lower() == "windows" else
               ["ping", "-c", "1", "-W", str(max(1, int(timeout))), address])
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   errors="replace", timeout=timeout + 1,
                                   creationflags=0x08000000 if platform.system().lower() == "windows" else 0)
        return completed.returncode == 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def get_dns_configuration(adapter_name, test_reachability=True):
    """Read configured adapter DNS independently of resolver responsiveness."""
    import re
    if not adapter_name or not re.match(r"^[\w .()\-]+$", adapter_name):
        return None
    script = (
        "$ErrorActionPreference='Stop'; "
        "try { "
        f"$a=Get-NetAdapter -Name '{adapter_name}' -ErrorAction Stop; "
        "$servers=@(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex "
        "-AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } "
        "| Where-Object { $_ }); "
        "[pscustomobject]@{adapter=$a.Name;servers=$servers} | ConvertTo-Json -Compress -Depth 3 "
        "} catch { exit 1 }"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=10,
            creationflags=0x08000000
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None
        value = json.loads(completed.stdout.strip().splitlines()[-1])
        servers = value.get("servers") or []
        if isinstance(servers, str):
            servers = [servers]
        servers = [server for server in servers if isinstance(server, str)]
        if not value.get("adapter"):
            return None
        checks = ([
            {"server": server, "resolves": dns_server_resolves(server)}
            for server in servers
        ] if test_reachability else [])
        return {
            "adapter": value["adapter"],
            "servers": servers,
            "checks": checks,
            "configured_server_reachable": (
                any(item["resolves"] for item in checks)
                if test_reachability else None
            ),
        }
    except (OSError, ValueError, subprocess.TimeoutExpired, IndexError):
        return None


def dns_server_resolves(server, hostname=None, timeout=1.5):
    """Ask one configured DNS server directly using a bounded UDP query."""
    try:
        address = ipaddress.ip_address(server)
        hostname = hostname or NETWORK_DNS_TEST_HOSTS[0]
        labels = hostname.rstrip(".").split(".")
        question = b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\0"
        query_id = random.randrange(0, 65536)
        packet = (query_id.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                  + question + b"\x00\x01\x00\x01")
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        endpoint = (str(address), 53, 0, 0) if family == socket.AF_INET6 else (str(address), 53)
        with socket.socket(family, socket.SOCK_DGRAM) as connection:
            connection.settimeout(timeout)
            connection.sendto(packet, endpoint)
            response, _ = connection.recvfrom(2048)
        return (
            len(response) >= 12
            and int.from_bytes(response[:2], "big") == query_id
            and bool(response[2] & 0x80)
            and (response[3] & 0x0F) == 0
            and int.from_bytes(response[6:8], "big") > 0
        )
    except (OSError, ValueError, UnicodeError, IndexError):
        return False


def check_network():
    """
    Measure network health.

    Packet loss is measured only against targets that answered at least
    once, so one target blocked by a firewall is not counted as loss.
    """

    jobs = [
        (host, port)
        for host, port in NETWORK_TEST_TARGETS
        for _ in range(NETWORK_PROBES_PER_TARGET)
    ]

    with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
        probe_results = list(pool.map(
            lambda job: tcp_probe(job[0], job[1], NETWORK_PROBE_TIMEOUT),
            jobs
        ))

    targets = []
    reachable_attempts = 0
    reachable_failures = 0
    latencies = []

    for host, port in NETWORK_TEST_TARGETS:

        outcomes = [
            result for job, result in zip(jobs, probe_results)
            if job == (host, port)
        ]

        successes = [ms for ok, ms in outcomes if ok]

        targets.append({
            "host": host,
            "reachable": bool(successes),
            "attempts": len(outcomes),
            "successes": len(successes)
        })

        if successes:
            reachable_attempts += len(outcomes)
            reachable_failures += len(outcomes) - len(successes)
            latencies.extend(successes)

    internet_reachable = bool(latencies)

    packet_loss_pct = (
        round(reachable_failures / reachable_attempts * 100, 1)
        if reachable_attempts else 100.0
    )

    latency_ms = (
        round(sum(latencies) / len(latencies), 1) if latencies else None
    )

    dns_working = any(
        dns_probe(hostname, NETWORK_DNS_TIMEOUT)
        for hostname in NETWORK_DNS_TEST_HOSTS
    )

    adapters = get_active_adapters()
    adapter_result = get_network_adapter_details()
    adapter_states = adapter_result.get("adapters") or []
    adapter_errors = adapter_result.get("errors") or []
    detail_by_name = {item.get("name"): item for item in adapter_states if item.get("name")}
    for adapter in adapters:
        detail = detail_by_name.get(adapter.get("name"))
        if detail:
            adapter.update(detail)
            adapter["virtual"] = not bool(detail.get("physical"))
    physical_inventory_available = bool(adapter_states) and not adapter_errors
    physical_adapters = (
        [a for a in adapters if a.get("physical") is True and not a.get("virtual")]
        if physical_inventory_available else
        [a for a in adapters if not a.get("virtual")]
    )
    selected_dns_adapter = next(
        (a for a in physical_adapters if a["name"] == NETWORK_ADAPTER_NAME), None
    )
    if selected_dns_adapter is None and len(physical_adapters) == 1:
        selected_dns_adapter = physical_adapters[0]
    dns_configuration = (
        get_dns_configuration(
            selected_dns_adapter["name"], test_reachability=not dns_working
        )
        if selected_dns_adapter else None
    )

    gateways = [gateway for adapter in adapter_states
                if adapter.get("status") == "Up"
                for gateway in (adapter.get("ipv4_gateways") or [])]
    gateway = gateways[0] if gateways else None
    gateway_reachable = gateway_probe(gateway) if gateway else None
    active_physical = [item for item in adapter_states
                       if item.get("physical") is True and item.get("status") == "Up"]
    local_connectivity = (
        bool(active_physical and any(item.get("ipv4_addresses") or item.get("ipv6_addresses")
                                     for item in active_physical))
        if adapter_states else
        bool(any(item.get("ipv4_addresses") or item.get("ipv6_addresses") for item in adapters))
        if adapters else None
    )

    problems = []

    if not physical_adapters:
        problems.append(
            "No active network adapter (cable unplugged or Wi-Fi switched off)"
        )

    if not internet_reachable:
        problems.append("No internet connectivity")

    else:

        if not dns_working:
            problems.append(
                "DNS resolution failing (internet is reachable by IP address)"
            )

        if packet_loss_pct >= NETWORK_PACKET_LOSS_THRESHOLD:
            problems.append(f"Packet loss {packet_loss_pct}%")

        if latency_ms is not None and latency_ms > NETWORK_LATENCY_THRESHOLD_MS:
            problems.append(f"High latency {latency_ms} ms")

    configured_state = next((item for item in adapter_states
                             if item.get("name") == NETWORK_ADAPTER_NAME), None)
    if configured_state:
        if configured_state.get("status") == "Disabled":
            problems.append(f"Adapter '{configured_state['name']}' is disabled")
        elif configured_state.get("status") == "Disconnected":
            problems.append(f"Adapter '{configured_state['name']}' is not connected to a network")

    if gateway_reachable is False and not internet_reachable:
        problems.append("The default gateway did not answer the ICMP probe; ICMP filtering can also cause this result")

    # If the Wi-Fi adapter is "Disconnected", find out whether the radio
    # itself is switched off (toggle / airplane mode) or just not connected.
    wifi_radio = None

    wifi_adapter = configured_state
    if wifi_adapter is None:
        wifi_candidates = [item for item in adapter_states if "wi-fi" in str(item.get("name") or "").casefold()
                           or "wireless" in str(item.get("interface_description") or "").casefold()]
        wifi_adapter = wifi_candidates[0] if len(wifi_candidates) == 1 else None
    configured_status = wifi_adapter.get("status") if wifi_adapter else None

    if configured_status == "Disconnected":

        wifi_radio = get_wifi_radio_state()

        if wifi_radio == "Off":
            problems.append(
                "Wi-Fi radio is switched off (Wi-Fi toggle or airplane mode)"
            )

        elif wifi_radio == "Disabled":
            problems.append(
                "Wi-Fi radio is disabled by a hardware switch or system policy"
            )

    return {
        "wifi_radio": wifi_radio,
        "adapter_states": adapter_states,
        "adapter_errors": adapter_errors,
        "physical_inventory_available": physical_inventory_available,
        "local_connectivity": local_connectivity,
        "default_gateway": gateway,
        "gateway_reachable": gateway_reachable,
        "internet_reachable": internet_reachable,
        "dns_working": dns_working,
        "dns_configuration": dns_configuration,
        "latency_ms": latency_ms,
        "packet_loss_pct": packet_loss_pct,
        "targets": targets,
        "active_adapters": adapters,
        "problems": problems
    }
