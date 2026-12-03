"""
Network healing for AutoHeal AI.

heal_network() runs a FIXED sequence of safe steps and stops as soon as
the network is healthy again:

    1. switch the Wi-Fi radio on if it was turned off
    2. switch the adapter back on if it is disabled  (administrator rights)
    3. reconnect to a saved Wi-Fi network (only if configured)
    4. flush the DNS cache
    5. renew the IP address                          (administrator rights)
    6. restart the network adapter                   (administrator rights)

The AI only decides WHETHER to run this. The steps, their order and the
safety checks are all fixed here in Python. Commands are fixed lists
(never a shell), and the adapter name must match a real adapter.
"""

import ctypes
import ipaddress
import os
import re
import subprocess
import time

from config import (
    AUTO_HEAL_NETWORK_ENABLED,
    NETWORK_ALLOW_RENEW_IP,
    NETWORK_ALLOW_ADAPTER_RESTART,
    NETWORK_ADAPTER_NAME,
    NETWORK_ENABLE_DISABLED_ADAPTER,
    NETWORK_ALLOW_WIFI_RADIO_ON,
    NETWORK_ALLOW_DNS_RESTORE,
    NETWORK_ALLOW_DNS_SWITCH,
    NETWORK_FALLBACK_DNS_SERVERS,
    NETWORK_WIFI_PROFILE,
    NETWORK_ADAPTER_RESTART_LOSS_PCT,
    NETWORK_QUICK_WAIT_SECONDS,
    NETWORK_RECOVERY_WAIT_SECONDS
)
from monitoring.network_monitor import (
    check_network, WIFI_RADIO_PREFIX, get_dns_configuration,
    dns_probe, NETWORK_DNS_TEST_HOSTS, NETWORK_DNS_TIMEOUT,
)
from healing.repair_approval import approval_matches, awaiting_approval_result


# Only plain adapter names are accepted (no quotes or command characters).
SAFE_ADAPTER_NAME = re.compile(r"^[\w .()\-]+$")

# Windows flag: do not open a console window for the command.
CREATE_NO_WINDOW = 0x08000000


def is_admin():
    """True if AutoHeal is running with administrator rights."""

    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def remote_session_detected():
    """Fail closed for known RDP/SSH sessions before connectivity-disrupting work."""
    for key in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        if os.environ.get(key):
            return True
    session_name = str(os.environ.get("SESSIONNAME") or "").casefold()
    if session_name.startswith("rdp-"):
        return True
    try:
        import psutil
        for user in psutil.users():
            terminal = str(getattr(user, "terminal", "") or "").casefold()
            host = str(getattr(user, "host", "") or "").casefold()
            if terminal.startswith("rdp-") or (host and host not in {"localhost", "127.0.0.1", "::1"}):
                return True
    except Exception:
        pass
    return False


def run_command(command, timeout):
    """
    Run one fixed command (a list, never a shell string).
    Returns (success, short output text).
    """

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW
        )

    except subprocess.TimeoutExpired:
        return False, "the command timed out"

    except (OSError, ValueError) as error:
        return False, str(error)[:200]

    output = (
        (completed.stdout or "") + " " + (completed.stderr or "")
    ).strip()

    output = " ".join(output.split())[:300]

    return completed.returncode == 0, output


def wait_for_recovery(max_seconds):
    """
    Check the network, and keep re-checking until it is healthy or the
    time is up. Returns the latest network measurement.
    """

    deadline = time.time() + max_seconds
    network = check_network()

    while network["problems"] and time.time() < deadline:
        time.sleep(2)
        network = check_network()

    return network


def adapter_restart_justified(network):
    """
    Restarting the adapter briefly cuts the connection, so it is only
    done when the network is down or very unreliable.
    """

    return (
        not network["internet_reachable"]
        or network["packet_loss_pct"] >= NETWORK_ADAPTER_RESTART_LOSS_PCT
    )


def choose_adapter(network):
    """
    Pick the ONE adapter that may be restarted.
    Returns (name, problem). Exactly one of them is None.
    """

    physical = [
        adapter["name"] for adapter in network.get("active_adapters", [])
        if adapter.get("physical") is True and not adapter.get("virtual")
        and not any(hint in str(adapter.get("name") or "").casefold()
                    for hint in ("loopback", "virtual", "vethernet", "vmware",
                                 "virtualbox", "hyper-v", "bluetooth", "wsl",
                                 "docker", "tailscale", "zerotier", "vpn", "tap-"))
    ]

    if NETWORK_ADAPTER_NAME:

        if NETWORK_ADAPTER_NAME in physical:
            name = NETWORK_ADAPTER_NAME
        else:
            return None, (
                f"the configured adapter '{NETWORK_ADAPTER_NAME}' is not "
                "an active physical adapter"
            )

    elif len(physical) == 1:
        name = physical[0]

    elif not physical:
        return None, "no active physical adapter was found"

    else:
        return None, (
            "several adapters are active; set NETWORK_ADAPTER_NAME in config.py"
        )

    if not SAFE_ADAPTER_NAME.match(name):
        return None, "the adapter name contains unsupported characters"

    return name, None


def configured_adapter_status(network):
    """Windows' status of the configured adapter, or None if unknown."""
    if not isinstance(NETWORK_ADAPTER_NAME, str) or not SAFE_ADAPTER_NAME.fullmatch(NETWORK_ADAPTER_NAME):
        return None
    matches = [
        adapter for adapter in network.get("adapter_states", [])
        if isinstance(adapter, dict) and adapter.get("name") == NETWORK_ADAPTER_NAME
    ]
    # Ambiguous or malformed monitor evidence is not sufficient authorization.
    if len(matches) != 1:
        return None
    return matches[0].get("status")


def step_wifi_radio_on(network):
    """Switch the Wi-Fi radio on, but only if Windows says it is Off."""

    if not NETWORK_ALLOW_WIFI_RADIO_ON:
        return {
            "step": "wifi_radio_on",
            "status": "skipped",
            "detail": "Disabled in config (NETWORK_ALLOW_WIFI_RADIO_ON)."
        }

    state = network.get("wifi_radio")

    if state == "Disabled":
        return {
            "step": "wifi_radio_on",
            "status": "skipped",
            "detail": (
                "The Wi-Fi radio is disabled by a hardware switch or policy. "
                "AutoHeal cannot change that."
            )
        }

    if state != "Off":
        return {
            "step": "wifi_radio_on",
            "status": "skipped",
            "detail": f"Not needed: Wi-Fi radio state is {state or 'unknown'}."
        }

    script = (
        "try {\n" + WIFI_RADIO_PREFIX +
        "if (-not $wifi) { 'NoRadio' } else { "
        "$result = Await ($wifi.SetStateAsync([Windows.Devices.Radios.RadioState]::On)) "
        "([Windows.Devices.Radios.RadioAccessStatus]); $result.ToString() }\n"
        "} catch { 'Error' }"
    )

    ok, output = run_command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        40
    )

    allowed = ok and output.strip().endswith("Allowed")

    if allowed:
        detail = "Wi-Fi radio switched on."
    else:
        detail = (
            f"Windows did not switch the Wi-Fi radio on ({output or 'no answer'}). "
            "Check airplane mode and Settings > Privacy > Radios."
        )

    return {
        "step": "wifi_radio_on",
        "status": "done" if allowed else "failed",
        "detail": detail
    }


def step_connect_wifi(network):
    """Reconnect to a saved Wi-Fi network (needs NETWORK_WIFI_PROFILE)."""

    if configured_adapter_status(network) != "Disconnected":
        return {
            "step": "connect_wifi",
            "status": "skipped",
            "detail": "Not needed: the adapter is not in the 'Disconnected' state."
        }

    if remote_session_detected():
        return {"step": "connect_wifi", "status": "skipped",
                "detail": "Wi-Fi reconnect was blocked because a remote session may depend on this connection."}

    if network.get("wifi_radio") in ("Off", "Disabled"):
        return {
            "step": "connect_wifi",
            "status": "skipped",
            "detail": "The Wi-Fi radio is not on."
        }

    if not NETWORK_WIFI_PROFILE:
        return {
            "step": "connect_wifi",
            "status": "skipped",
            "detail": (
                "Set NETWORK_WIFI_PROFILE in config.py to reconnect "
                "automatically (Windows normally reconnects by itself)."
            )
        }

    if not SAFE_ADAPTER_NAME.match(NETWORK_WIFI_PROFILE):
        return {
            "step": "connect_wifi",
            "status": "skipped",
            "detail": "The Wi-Fi profile name contains unsupported characters."
        }

    command = ["netsh", "wlan", "connect", f"name={NETWORK_WIFI_PROFILE}"]

    if NETWORK_ADAPTER_NAME and SAFE_ADAPTER_NAME.match(NETWORK_ADAPTER_NAME):
        command.append(f"interface={NETWORK_ADAPTER_NAME}")

    ok, output = run_command(command, 30)

    return {
        "step": "connect_wifi",
        "status": "done" if ok else "failed",
        "detail": output or f"Reconnect to '{NETWORK_WIFI_PROFILE}' requested."
    }


def step_enable_adapter(network, admin):
    """Switch the configured adapter on, but only if it is disabled."""

    if not NETWORK_ENABLE_DISABLED_ADAPTER:
        return {
            "step": "enable_adapter",
            "status": "skipped",
            "detail": "Disabled in config (NETWORK_ENABLE_DISABLED_ADAPTER)."
        }

    if not NETWORK_ADAPTER_NAME:
        return {
            "step": "enable_adapter",
            "status": "skipped",
            "detail": "Set NETWORK_ADAPTER_NAME in config.py to use this step."
        }

    status = configured_adapter_status(network)

    if status != "Disabled":
        return {
            "step": "enable_adapter",
            "status": "skipped",
            "detail": f"Not needed: adapter status is {status or 'unknown'}."
        }

    if remote_session_detected():
        return {"step": "enable_adapter", "status": "skipped",
                "detail": "Adapter changes were blocked because a remote session may depend on this connection."}

    if not SAFE_ADAPTER_NAME.fullmatch(NETWORK_ADAPTER_NAME):
        return {
            "step": "enable_adapter",
            "status": "skipped",
            "detail": "The adapter name contains unsupported characters."
        }

    if not admin:
        return {
            "step": "enable_adapter",
            "status": "skipped",
            "detail": "Needs administrator rights. Run AutoHeal as administrator."
        }

    ok, output = run_command(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"Enable-NetAdapter -Name '{NETWORK_ADAPTER_NAME}' -Confirm:$false"
        ],
        60
    )

    return {
        "step": "enable_adapter",
        "status": "done" if ok else "failed",
        "adapter": NETWORK_ADAPTER_NAME,
        "detail": output or f"Adapter '{NETWORK_ADAPTER_NAME}' switched on."
    }


def step_flush_dns(admin=None):

    # Flushing the DNS cache requires an elevated token on Windows. Do not
    # spawn an elevation prompt here; follow the same preflight used by the
    # other privileged network repair steps.
    if admin is None:
        admin = is_admin()

    if not admin:
        return {
            "step": "flush_dns",
            "status": "skipped",
            "detail": "Needs administrator rights. Run AutoHeal as administrator, then retry flush_dns."
        }

    ok, output = run_command(["ipconfig", "/flushdns"], 20)

    return {
        "step": "flush_dns",
        "status": "done" if ok else "failed",
        "detail": output or "DNS cache flushed."
    }


def step_restore_dns_server(network, admin):
    """Restore the diagnosed active adapter to DHCP/router-provided DNS."""
    config = network.get("dns_configuration") or {}
    adapter_name = config.get("adapter")
    if (network.get("dns_working") or not network.get("internet_reachable")
            or not config.get("servers")
            or config.get("configured_server_reachable", True)):
        return {"step": "restore_dns_server", "status": "skipped",
                "detail": "Diagnostics do not confirm an unreachable configured DNS server."}
    if not NETWORK_ALLOW_DNS_RESTORE:
        return {"step": "restore_dns_server", "status": "skipped",
                "detail": "Disabled in config (NETWORK_ALLOW_DNS_RESTORE)."}
    if remote_session_detected():
        return {"step": "restore_dns_server", "status": "skipped",
                "detail": "DNS configuration changes were blocked because a remote session may depend on this connection."}
    if not admin:
        return {"step": "restore_dns_server", "status": "skipped",
                "detail": "Needs administrator rights. Run AutoHeal as administrator."}
    if not adapter_name or not SAFE_ADAPTER_NAME.match(adapter_name):
        return {"step": "restore_dns_server", "status": "skipped",
                "detail": "No safely identified active adapter is available."}
    script = (f"Set-DnsClientServerAddress -InterfaceAlias '{adapter_name}' "
              "-ResetServerAddresses -ErrorAction Stop")
    ok, output = run_command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], 30
    )
    return {"step": "restore_dns_server", "status": "done" if ok else "failed",
            "adapter": adapter_name,
            "dns_configuration_changed": bool(ok),
            "detail": output or ("Adapter DNS reset to automatic/DHCP DNS." if ok
                                  else "Windows could not restore automatic DNS.")}


def set_adapter_ipv4_dns(adapter_name, servers):
    """Set only one adapter's IPv4 DNS; an empty list restores automatic DNS."""
    if not adapter_name or not SAFE_ADAPTER_NAME.fullmatch(adapter_name):
        return False, "No safely identified active adapter is available."
    if any(not isinstance(server, str) or not _is_ipv4_address(server) for server in servers):
        return False, "DNS server list contains an invalid IPv4 address."
    if not servers:
        # netsh interface ipv4 is explicitly family scoped; this leaves IPv6 untouched.
        return run_command(
            ["netsh", "interface", "ipv4", "set", "dnsservers",
             f"name={adapter_name}", "source=dhcp"], 15
        )
    server_list = ",".join(f"'{server}'" for server in servers)
    script = (
        "$ErrorActionPreference='Stop'; "
        "try { "
        f"Set-DnsClientServerAddress -InterfaceAlias '{adapter_name}' "
        f"-ServerAddresses @({server_list}) -ErrorAction Stop; "
        "'DNS addresses applied' "
        "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
    )
    return run_command(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], 20
    )


def _is_ipv4_address(value):
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def step_switch_dns_server(network, admin):
    """Switch only the diagnosed adapter to Cloudflare IPv4 DNS transactionally."""
    config = network.get("dns_configuration") or {}
    adapter_name = config.get("adapter")
    if network.get("dns_working") or not network.get("internet_reachable"):
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "Diagnostics do not confirm an isolated DNS failure."}
    if not NETWORK_ALLOW_DNS_SWITCH:
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "Disabled in config (NETWORK_ALLOW_DNS_SWITCH)."}
    if remote_session_detected():
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "DNS configuration changes were blocked because a remote session may depend on this connection."}
    if not admin:
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "Needs administrator rights. Run AutoHeal as administrator."}
    if not adapter_name or not SAFE_ADAPTER_NAME.fullmatch(adapter_name):
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "No safely identified active adapter is available."}
    active = {item.get("name") for item in network.get("active_adapters", [])}
    if adapter_name not in active:
        return {"step": "switch_dns_server", "status": "skipped",
                "detail": "The diagnosed adapter is not confirmed active; no adapter was changed."}

    try:
        fallback = tuple(NETWORK_FALLBACK_DNS_SERVERS)
        if len(fallback) != 2 or any(not _is_ipv4_address(item) for item in fallback):
            raise ValueError("fallback DNS configuration must contain two IPv4 addresses")
    except (TypeError, ValueError):
        return {"step": "switch_dns_server", "status": "failed",
                "detail": "Fallback DNS configuration is invalid."}

    current = get_dns_configuration(adapter_name, test_reachability=False)
    if not current or current.get("adapter") != adapter_name:
        return {"step": "switch_dns_server", "status": "failed", "adapter": adapter_name,
                "detail": "Could not save the adapter's current IPv4 DNS configuration; no change was made."}
    previous = list(current.get("servers") or [])
    if [item.strip() for item in previous] == list(fallback):
        return {"step": "switch_dns_server", "status": "skipped", "adapter": adapter_name,
                "dns_servers_before": previous, "dns_servers_after": previous,
                "detail": "Cloudflare DNS is already configured on this adapter."}

    interrupted = False
    try:
        changed, output = set_adapter_ipv4_dns(adapter_name, fallback)
    except KeyboardInterrupt:
        # If the operator cancels the Windows command, roll back before
        # returning control. Do not swallow interrupts during unrelated steps.
        changed, output, interrupted = False, "DNS command interrupted by user", True

    def rollback():
        try:
            restored, restore_output = set_adapter_ipv4_dns(adapter_name, previous)
        except KeyboardInterrupt:
            return False, "rollback interrupted by user", False
        restored_config = get_dns_configuration(adapter_name, test_reachability=False) if restored else None
        rollback_verified = bool(
            restored_config and restored_config.get("adapter") == adapter_name
            and list(restored_config.get("servers") or []) == previous
        )
        if not previous and restored:
            rollback_verified = bool(restored_config and not restored_config.get("servers"))
        return restored, restore_output, rollback_verified

    if not changed:
        _, restore_output, rollback_verified = rollback()
        detail = output or "Windows could not set IPv4 DNS."
        detail += " Previous IPv4 DNS settings restored." if rollback_verified else (
            f" Rollback failed: {restore_output or 'previous settings could not be verified'}."
        )
        return {"step": "switch_dns_server", "status": "failed", "adapter": adapter_name,
                "dns_servers_before": previous, "rollback_attempted": True,
                "rollback_verified": rollback_verified, "interrupted": interrupted,
                "detail": detail}

    applied = get_dns_configuration(adapter_name, test_reachability=False)
    applied_servers = list((applied or {}).get("servers") or [])
    configured = (
        bool(applied) and applied.get("adapter") == adapter_name
        and [item.strip() for item in applied_servers] == list(fallback)
    )
    resolved = bool(configured and dns_probe(NETWORK_DNS_TEST_HOSTS[0], NETWORK_DNS_TIMEOUT))
    if configured and resolved:
        return {"step": "switch_dns_server", "status": "done", "adapter": adapter_name,
                "dns_configuration_changed": True, "dns_servers_before": previous,
                "dns_servers_after": applied_servers, "dns_resolution_verified": True,
                "detail": "Cloudflare IPv4 DNS was applied and DNS resolution succeeded."}

    restored, restore_output, rollback_verified = rollback()
    reason = "DNS resolution did not succeed after switching." if configured else "Windows did not apply the requested IPv4 DNS configuration."
    if not restored:
        reason += f" Rollback failed: {restore_output or 'Windows rejected the previous settings'}."
    elif not rollback_verified:
        reason += " Rollback was requested but could not be verified."
    else:
        reason += " Previous IPv4 DNS settings were restored."
    return {"step": "switch_dns_server", "status": "failed", "adapter": adapter_name,
            "dns_configuration_changed": False, "dns_servers_before": previous,
            "dns_servers_after": applied_servers, "dns_resolution_verified": False,
            "rollback_attempted": True, "rollback_verified": rollback_verified,
            "interrupted": interrupted,
            "detail": reason}


def step_renew_ip(network, admin):

    if not NETWORK_ALLOW_RENEW_IP:
        return {
            "step": "renew_ip",
            "status": "skipped",
            "detail": "Disabled in config (NETWORK_ALLOW_RENEW_IP)."
        }

    if not admin:
        return {
            "step": "renew_ip",
            "status": "skipped",
            "detail": "Needs administrator rights. Run AutoHeal as administrator."
        }

    if remote_session_detected():
        return {"step": "renew_ip", "status": "skipped",
                "detail": "IP renewal was blocked because a remote session may depend on this connection."}

    if network.get("internet_reachable") is True and network.get("dns_working") is False:
        return {"step": "renew_ip", "status": "skipped",
                "detail": "IP renewal is not appropriate for an isolated DNS failure while internet connectivity works."}

    adapter_name, selection_problem = choose_adapter(network)
    if not adapter_name:
        return {
            "step": "renew_ip",
            "status": "skipped",
            "detail": (
                "IP renewal was not run because no single eligible adapter "
                f"could be selected ({selection_problem or 'adapter selection failed'})."
            ),
        }

    if not isinstance(adapter_name, str) or not SAFE_ADAPTER_NAME.fullmatch(adapter_name):
        return {
            "step": "renew_ip",
            "status": "skipped",
            "detail": "IP renewal was not run because the selected adapter name is invalid.",
        }

    # Always scope renewal to the adapter selected and validated above.
    command = ["ipconfig", "/renew", adapter_name]

    ok, output = run_command(command, 60)

    return {
        "step": "renew_ip",
        "status": "done" if ok else "failed",
        "adapter": adapter_name,
        "detail": output or (
            f"IP renewal completed for adapter '{adapter_name}'."
            if ok else
            f"IP renewal failed for adapter '{adapter_name}' (ipconfig returned a nonzero exit status)."
        )
    }


def step_restart_adapter(network, admin):

    if not NETWORK_ALLOW_ADAPTER_RESTART:
        return {
            "step": "restart_adapter",
            "status": "skipped",
            "detail": "Disabled in config (NETWORK_ALLOW_ADAPTER_RESTART)."
        }

    if not adapter_restart_justified(network):
        return {
            "step": "restart_adapter",
            "status": "skipped",
            "detail": (
                "Not needed: the internet is reachable and packet loss is "
                "below the restart limit."
            )
        }

    if not admin:
        return {
            "step": "restart_adapter",
            "status": "skipped",
            "detail": "Needs administrator rights. Run AutoHeal as administrator."
        }

    if remote_session_detected():
        return {"step": "restart_adapter", "status": "skipped",
                "detail": "Adapter restart was blocked because a remote session may depend on this connection."}

    adapter_name, problem = choose_adapter(network)

    if not adapter_name:
        return {
            "step": "restart_adapter",
            "status": "skipped",
            "detail": f"Not restarted because {problem}."
        }

    ok, output = run_command(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"Restart-NetAdapter -Name '{adapter_name}' -Confirm:$false"
        ],
        60
    )

    return {
        "step": "restart_adapter",
        "status": "done" if ok else "failed",
        "adapter": adapter_name,
        "detail": output or f"Adapter '{adapter_name}' restarted."
    }


NETWORK_REPAIR_ACTIONS = {
    "enable_wifi_radio",
    "enable_network_adapter",
    "reconnect_wifi",
    "flush_dns",
    "restore_dns_server",
    "switch_dns_server",
    "renew_ip",
    "restart_network_adapter",
}


def execute_network_repair_action(action, approval=None):
    """Run one known network repair and report its measured effect."""

    if action not in NETWORK_REPAIR_ACTIONS:
        return {"status": "blocked", "reason": "Unsupported network repair action."}

    if not approval_matches(approval, action):
        return awaiting_approval_result(action)

    if not AUTO_HEAL_NETWORK_ENABLED:
        return {"status": "blocked", "action": action,
                "reason": "Network healing is disabled (AUTO_HEAL_NETWORK_ENABLED)."}

    before = check_network()
    if not before["problems"]:
        return {"status": "skipped", "action": action,
                "reason": "The network is healthy now; nothing to repair.",
                "network_before": before, "network_after": before,
                "attempted": False, "action_succeeded": False,
                "network_improved": False, "network_recovered": True,
                "final_network_healthy": True, "verification_performed": True,
                "verification_result": "healthy"}

    admin = is_admin()
    runners = {
        "enable_wifi_radio": lambda: step_wifi_radio_on(before),
        "enable_network_adapter": lambda: step_enable_adapter(before, admin),
        "reconnect_wifi": lambda: step_connect_wifi(before),
        "flush_dns": lambda: step_flush_dns(admin),
        "restore_dns_server": lambda: step_restore_dns_server(before, admin),
        "switch_dns_server": lambda: step_switch_dns_server(before, admin),
        "renew_ip": lambda: step_renew_ip(before, admin),
        "restart_network_adapter": lambda: step_restart_adapter(before, admin),
    }
    step = runners[action]()

    # A successful command is not proof of recovery; measure the network again.
    after = wait_for_recovery(
        NETWORK_QUICK_WAIT_SECONDS
        if action == "flush_dns" else NETWORK_RECOVERY_WAIT_SECONDS
    ) if step["status"] == "done" else check_network()

    improved = (
        len(after["problems"]) < len(before["problems"])
        or (not before["dns_working"] and after["dns_working"])
        or (not before["internet_reachable"] and after["internet_reachable"])
    )
    recovered = not after["problems"]
    if recovered:
        result_status = "recovered"
    elif improved:
        result_status = "improved"
    elif step["status"] == "skipped":
        result_status = "skipped"
    elif step["status"] == "done":
        result_status = "no_improvement"
    else:
        result_status = "failed"

    return {
        "status": result_status,
        "action": action,
        "attempted": step["status"] in {"done", "failed"},
        "action_succeeded": step["status"] == "done",
        "final_network_healthy": recovered,
        "verification_performed": True,
        "verification_result": "healthy" if recovered else "problems_remain",
        "affected_adapter": step.get("adapter") or (
            NETWORK_ADAPTER_NAME if action in {"enable_network_adapter", "reconnect_wifi"}
            and NETWORK_ADAPTER_NAME else None
        ),
        "network_improved": improved,
        "network_recovered": recovered,
        "dns_configuration_changed": bool(step.get("dns_configuration_changed")),
        "interrupted": bool(step.get("interrupted")),
        "step": step,
        "network_before": before,
        "network_after": after,
        "problems_before": before["problems"],
        "problems_after": after["problems"],
        "is_admin": admin,
    }


def heal_network(system_data=None):
    """
    Run the repair sequence, re-testing the network after every step.
    """

    return {
        "status": "blocked",
        "action": "network_heal",
        "reason": "Composite network repair is disabled; approve one specific network action at a time.",
    }

    if not AUTO_HEAL_NETWORK_ENABLED:
        return {
            "status": "blocked",
            "action": "network_heal",
            "reason": "Network healing is disabled (AUTO_HEAL_NETWORK_ENABLED)."
        }

    before = check_network()

    if not before["problems"]:
        return {
            "status": "skipped",
            "action": "network_heal",
            "reason": "The network is healthy now; nothing to repair.",
            "network_after": before
        }

    admin = is_admin()
    steps = []
    current = before

    # Each entry: (function, seconds to wait for recovery afterwards)
    sequence = [
        (lambda net: step_wifi_radio_on(net), NETWORK_RECOVERY_WAIT_SECONDS),
        (lambda net: step_enable_adapter(net, admin), NETWORK_RECOVERY_WAIT_SECONDS),
        (lambda net: step_connect_wifi(net), NETWORK_RECOVERY_WAIT_SECONDS),
        (lambda net: step_restore_dns_server(net, admin), NETWORK_RECOVERY_WAIT_SECONDS),
        (lambda net: step_flush_dns(admin), NETWORK_QUICK_WAIT_SECONDS),
        (lambda net: step_renew_ip(net, admin), NETWORK_RECOVERY_WAIT_SECONDS),
        (lambda net: step_restart_adapter(net, admin), NETWORK_RECOVERY_WAIT_SECONDS)
    ]

    for run_step, wait_seconds in sequence:

        step = run_step(current)

        if step["status"] == "done":
            current = wait_for_recovery(wait_seconds)
            step["recovered"] = not current["problems"]

        steps.append(step)

        if not current["problems"]:
            break

    recovered = not current["problems"]
    ran_any = any(step["status"] == "done" for step in steps)

    if recovered:
        status = "completed"
        message = "The network recovered after the repair steps."

    elif ran_any:
        status = "partial"
        message = (
            "Repair steps ran, but the network still has problems. "
            "The cause may be the router, the ISP or the Wi-Fi signal."
        )

    else:
        status = "failed"
        message = "No repair step could be completed."

    return {
        "status": status,
        "action": "network_heal",
        "is_admin": admin,
        "problems_before": before["problems"],
        "problems_after": current["problems"],
        "steps": steps,
        "network_before": before,
        "network_after": current,
        "message": message
    }
