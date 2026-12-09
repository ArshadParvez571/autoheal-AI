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
    NETWORK_PACKET_LOSS_THRESHOLD,
    NETWORK_FALLBACK_DNS_SERVERS,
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


def tcp_probe(host, port, timeout, source_address=None):
    """One TCP connection attempt. Returns (success, milliseconds)."""

    start = time.perf_counter()

    try:
        source = (source_address, 0) if source_address else None
        connection = socket.create_connection(
            (host, port), timeout=timeout, source_address=source
        )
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


def _dns_management_query_powershell():
    """Read static vs DHCP IPv4 DNS source from this interface's TCP/IP key."""
    return r"""
$dnsManagedByDhcp = $null
$manualDns = ''
$dhcpDns = ''
try {
    # Match on InterfaceIndex (= Get-NetAdapter ifIndex). The WMI "Index"
    # property is a different number, so filtering on it found no adapter
    # and left the DNS source unknown.
    $dnsInterface = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration `
        -Filter "InterfaceIndex = $($adapter.ifIndex)" -ErrorAction Stop
    if ($dnsInterface -and $dnsInterface.SettingID) {
        $dnsRegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($dnsInterface.SettingID)"
        $dnsRegistry = Get-ItemProperty -Path $dnsRegistryPath -ErrorAction Stop
        $manualDns = [string]$dnsRegistry.NameServer
        $dhcpDns = [string]$dnsRegistry.DhcpNameServer
        if ($manualDns) { $dnsManagedByDhcp = $false }
        elseif ($dhcpDns) { $dnsManagedByDhcp = $true }
    }
} catch { }
"""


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
        ipv4_apipa_addresses = []
        ipv6_addresses = []
        address_details = []
        for address in addresses.get(name, []):
            value = str(address.address).split("%", 1)[0]
            if address.family == socket.AF_INET:
                try:
                    parsed = ipaddress.ip_address(value)
                except ValueError:
                    parsed = None
                if parsed and parsed.is_link_local:
                    ipv4_apipa_addresses.append(value)
                elif (parsed and not parsed.is_loopback and not parsed.is_unspecified
                      and not parsed.is_multicast):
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
            "ipv4_apipa_addresses": ipv4_apipa_addresses,
            "has_usable_ipv4": bool(ipv4_addresses),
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


def get_saved_wifi_networks_in_range(adapter_name=None):
    """
    Read-only: saved Wi-Fi profiles whose network is currently visible and
    secured (WPA2/WPA3). Open networks are excluded because their name can be
    spoofed. Parsing relies on English netsh labels; anything unreadable gives
    no candidates (fail closed).
    """
    import re
    result = {"saved_profiles": [], "visible": [], "candidates": [], "error": None}
    networks_command = ["netsh", "wlan", "show", "networks"]
    if adapter_name and re.fullmatch(r"[\w .()\-]+", adapter_name):
        networks_command.append(f"interface={adapter_name}")
    try:
        outputs = []
        for command in (["netsh", "wlan", "show", "profiles"], networks_command):
            completed = subprocess.run(
                command, capture_output=True, text=True, errors="replace",
                timeout=10, creationflags=0x08000000,
            )
            if completed.returncode != 0:
                detail = (completed.stdout or completed.stderr or "netsh failed").strip()
                result["error"] = " ".join(detail.split())[:200]
                return result
            outputs.append(completed.stdout or "")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result["error"] = f"Saved Wi-Fi networks unavailable ({type(error).__name__})."
        return result

    profiles_output, networks_output = outputs
    for line in profiles_output.splitlines():
        match = re.match(r"^\s*(?:All|Current) User Profile\s*:\s*(.+?)\s*$", line)
        if match:
            result["saved_profiles"].append(match.group(1))

    current = None
    for line in networks_output.splitlines():
        ssid = re.match(r"^SSID \d+\s*:\s*(.*?)\s*$", line)
        if ssid:
            current = {"ssid": ssid.group(1), "authentication": None}
            result["visible"].append(current)
            continue
        auth = re.match(r"^\s*Authentication\s*:\s*(.+?)\s*$", line)
        if auth and current is not None and current["authentication"] is None:
            current["authentication"] = auth.group(1)

    secured_in_range = {
        item["ssid"] for item in result["visible"]
        if item["ssid"] and "WPA" in str(item["authentication"] or "").upper()
    }
    result["candidates"] = sorted(
        {name for name in result["saved_profiles"] if name in secured_in_range}
    )
    if not result["saved_profiles"]:
        result["error"] = "No saved Wi-Fi profiles could be read."
    return result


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
    # A disabled/disconnected adapter has no IP interface, so these queries
    # throw (Get-NetIPConfiguration even ignores SilentlyContinue here).
    # Record "no data" for those so the adapter (and its Disabled status)
    # stays in the inventory; an Up adapter still fails closed as before.
    $ip = $null
    try {
        $ip = Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue
    } catch {
        if ([string]$adapter.Status -eq 'Up') { throw }
    }
    $ipv4 = @()
    # An Up adapter with NO IPv4 address at all (e.g. after ipconfig /release)
    # makes Get-NetIPAddress raise ObjectNotFound. That is real evidence
    # (empty IPv4 list), not a query failure; any other error still fails closed.
    try {
        $ipv4 = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.IPAddress })
    } catch {
        if ([string]$adapter.Status -eq 'Up' -and [string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
    }
    $ipInterface = $null
    try {
        $ipInterface = Get-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    } catch {
        if ([string]$adapter.Status -eq 'Up') { throw }
    }
""" + _dns_management_query_powershell() + r"""
    [pscustomobject]@{
        name = $adapter.Name
        status = [string]$adapter.Status
        dhcp_enabled = if ($ipInterface) { ([string]$ipInterface.Dhcp -eq 'Enabled') } else { $null }
        dns_managed_by_dhcp = $dnsManagedByDhcp
        physical = $true
        interface_index = $adapter.ifIndex
        interface_description = $adapter.InterfaceDescription
        mac_address = $adapter.MacAddress
        link_speed = [string]$adapter.LinkSpeed
        ipv4_addresses = $ipv4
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
        "$adapter=$a; "
        + _dns_management_query_powershell()
        + " "
        "$servers=@(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex "
        "-AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } "
        "| Where-Object { $_ }); "
        "[pscustomobject]@{adapter=$a.Name;servers=$servers;manual_servers=$manualDns; "
        "dhcp_servers=$dhcpDns;dns_managed_by_dhcp=$dnsManagedByDhcp} "
        "| ConvertTo-Json -Compress -Depth 3 "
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
        manual_servers = value.get("manual_servers") or []
        if isinstance(manual_servers, str):
            manual_servers = [item for item in manual_servers.replace(",", " ").split() if item]
        dhcp_servers = value.get("dhcp_servers") or []
        if isinstance(dhcp_servers, str):
            dhcp_servers = [item for item in dhcp_servers.replace(",", " ").split() if item]
        if not value.get("adapter"):
            return None
        checks = ([
            {"server": server, "resolves": dns_server_resolves(server)}
            for server in servers
        ] if test_reachability else [])
        return {
            "adapter": value["adapter"],
            "servers": servers,
            "manual_servers": manual_servers,
            "dhcp_servers": dhcp_servers,
            "dns_managed_by_dhcp": (
                value.get("dns_managed_by_dhcp")
                if isinstance(value.get("dns_managed_by_dhcp"), bool) else None
            ),
            "configured_dns_matches_fallback": (
                {item.strip() for item in servers}
                == {str(item).strip() for item in NETWORK_FALLBACK_DNS_SERVERS}
                if servers else False
            ),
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


def _usable_ipv4_addresses(addresses):
    usable = []
    apipa = []
    for value in addresses or []:
        try:
            address = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            continue
        if address.version != 4:
            continue
        if address.is_link_local:
            apipa.append(str(address))
        elif not address.is_loopback and not address.is_unspecified and not address.is_multicast:
            usable.append(str(address))
    return usable, apipa


def _target_adapter_evidence(adapter_states, active_adapters, adapter_errors):
    """Return explicit target identity/IP evidence; unavailable values stay None."""
    if adapter_errors:
        return {
            "name": NETWORK_ADAPTER_NAME or None,
            "unique": None,
            "active": None,
            "physical": None,
            "dhcp_enabled": None,
            "ipv4_addresses": None,
            "ipv4_apipa_addresses": None,
            "has_usable_ipv4": None,
            "default_gateways": None,
        }

    states = [item for item in adapter_states if isinstance(item, dict)]
    if NETWORK_ADAPTER_NAME:
        matches = [item for item in states if item.get("name") == NETWORK_ADAPTER_NAME]
    else:
        matches = [item for item in states if item.get("physical") is True]
        if len(matches) != 1:
            matches = []

    if len(matches) != 1:
        return {
            "name": NETWORK_ADAPTER_NAME or None,
            "unique": False,
            "active": False,
            "physical": None,
            "dhcp_enabled": None,
            "ipv4_addresses": None,
            "ipv4_apipa_addresses": None,
            "has_usable_ipv4": None,
            "default_gateways": None,
        }

    item = matches[0]
    addresses = item.get("ipv4_addresses")
    if addresses is None:
        active_match = next((adapter for adapter in active_adapters
                             if adapter.get("name") == item.get("name")), {})
        addresses = list(active_match.get("ipv4_addresses") or [])
        addresses.extend(active_match.get("ipv4_apipa_addresses") or [])
        if not addresses and active_match.get("ipv4"):
            addresses = [active_match["ipv4"]]
    usable, apipa = _usable_ipv4_addresses(addresses)
    status = item.get("status")
    return {
        "name": item.get("name"),
        "status": status,
        "unique": True,
        "active": status == "Up",
        "physical": item.get("physical") if isinstance(item.get("physical"), bool) else None,
        "dhcp_enabled": item.get("dhcp_enabled") if isinstance(item.get("dhcp_enabled"), bool) else None,
        "ipv4_addresses": usable + apipa,
        "ipv4_apipa_addresses": apipa,
        "has_usable_ipv4": bool(usable) if addresses is not None else None,
        "default_gateways": item.get("ipv4_gateways"),
    }


def _probe_adapter_path(source_address):
    """Measure TCP reachability and loss through one adapter source address."""
    if not source_address:
        return None, None
    jobs = [
        (host, port)
        for host, port in NETWORK_TEST_TARGETS
        for _ in range(NETWORK_PROBES_PER_TARGET)
    ]
    with ThreadPoolExecutor(max_workers=max(1, min(6, len(jobs)))) as pool:
        results = list(pool.map(
            lambda job: tcp_probe(
                job[0], job[1], NETWORK_PROBE_TIMEOUT,
                source_address=source_address,
            ),
            jobs,
        ))

    reachable_targets = []
    attempts = 0
    failures = 0
    for host, port in NETWORK_TEST_TARGETS:
        outcomes = [result for job, result in zip(jobs, results) if job == (host, port)]
        successes = [elapsed for ok, elapsed in outcomes if ok]
        if successes:
            reachable_targets.append(True)
            attempts += len(outcomes)
            failures += len(outcomes) - len(successes)

    if not reachable_targets:
        return False, 100.0
    return True, round(failures / attempts * 100, 1)


def _independent_connection_available(adapter_states, target_adapter, adapter_errors):
    """Probe another active physical IPv4 path using its own source address."""
    if adapter_errors or target_adapter.get("unique") is not True:
        return None

    candidates = []
    for item in adapter_states:
        if (not isinstance(item, dict) or item.get("name") == target_adapter.get("name")
                or item.get("physical") is not True or item.get("status") != "Up"
                or not item.get("ipv4_gateways")):
            continue
        usable, _ = _usable_ipv4_addresses(item.get("ipv4_addresses"))
        if usable:
            candidates.extend((item.get("name"), address) for address in usable)

    if not candidates:
        return False

    for _, source_address in candidates:
        reachable, _ = _probe_adapter_path(source_address)
        if reachable is True:
            return True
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
    configured_matches = [a for a in physical_adapters
                          if a.get("name") == NETWORK_ADAPTER_NAME]
    selected_dns_adapter = configured_matches[0] if len(configured_matches) == 1 else None
    if not NETWORK_ADAPTER_NAME and len(physical_adapters) == 1:
        selected_dns_adapter = physical_adapters[0]
    elif not NETWORK_ADAPTER_NAME and len(physical_adapters) != 1:
        selected_dns_adapter = None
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
    target_adapter = _target_adapter_evidence(
        adapter_states, adapters, adapter_errors
    )
    target_addresses, _ = _usable_ipv4_addresses(target_adapter.get("ipv4_addresses"))
    target_path_reachable, target_packet_loss_pct = (
        _probe_adapter_path(target_addresses[0])
        if target_adapter.get("unique") is True and target_adapter.get("active") is True
        and target_addresses else (None, None)
    )
    target_adapter["internet_reachable"] = target_path_reachable
    target_adapter["packet_loss_pct"] = target_packet_loss_pct
    independent_connection_available = _independent_connection_available(
        adapter_states, target_adapter, adapter_errors
    )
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
        elif configured_state.get("status") != "Up":
            state = configured_state.get("status") or "unknown"
            problems.append(
                f"Adapter '{configured_state['name']}' state is unavailable ({state})"
            )

    # An Up adapter without a usable IPv4 lease (none at all, or only APIPA
    # 169.254.x.x - e.g. after ipconfig /release) is an IP/DHCP problem, not a
    # Wi-Fi disconnection. Named here so diagnosis does not confuse the two.
    if (not internet_reachable and target_adapter.get("unique") is True
            and target_adapter.get("active") is True
            and target_adapter.get("has_usable_ipv4") is False):
        problems.append(
            f"Adapter '{target_adapter.get('name')}' is connected but has no usable "
            "IPv4 address (DHCP lease missing or APIPA 169.254.x.x)"
        )

    if gateway_reachable is False and not internet_reachable:
        problems.append("The default gateway did not answer the ICMP probe; ICMP filtering can also cause this result")

    # If the Wi-Fi adapter is "Disconnected", find out whether the radio
    # itself is switched off (toggle / airplane mode) or just not connected.
    wifi_radio = None
    wifi_reconnect = None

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

        elif wifi_radio == "On":
            # Evidence for reconnect_wifi: which saved, secured networks are in range.
            wifi_reconnect = get_saved_wifi_networks_in_range(wifi_adapter.get("name"))

    return {
        "wifi_radio": wifi_radio,
        "wifi_reconnect": wifi_reconnect,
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
        "target_adapter": target_adapter,
        "independent_connection_available": independent_connection_available,
        "problems": problems
    }
