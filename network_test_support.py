"""Shared helpers for the Stage 2 network test files.

This module is not a test file (pytest does not collect it). It provides:

* network_test_safety  - a fixture that blocks every real Windows command and
                         network probe, pins the network config values and
                         assumes a local (non-remote) session, so results do
                         not depend on config.py or on the machine.
* pinned_config(...)   - a context manager to change config values in a test.
* diagnostics(action)  - synthetic monitor output that fully satisfies the
                         evidence policy for ONE network repair action.
* with_field(...)      - copy diagnostics with one field changed or removed.
"""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
import socket
import subprocess
from unittest.mock import patch

import pytest

from agent import agent_controller as controller
from healing import network_repair


NETWORK_ACTIONS = (
    "enable_wifi_radio",
    "enable_network_adapter",
    "reconnect_wifi",
    "flush_dns",
    "restore_dns_server",
    "switch_dns_server",
    "renew_ip",
    "restart_network_adapter",
)

# Values the tests assume, independent of what config.py currently says.
DEFAULT_TEST_CONFIG = {
    "AUTO_HEAL_NETWORK_ENABLED": True,
    "NETWORK_ADAPTER_NAME": "Wi-Fi",
    "NETWORK_ENABLE_DISABLED_ADAPTER": True,
    "NETWORK_ALLOW_WIFI_RADIO_ON": True,
    "NETWORK_ALLOW_DNS_RESTORE": True,
    "NETWORK_ALLOW_DNS_SWITCH": True,
    "NETWORK_FALLBACK_DNS_SERVERS": ("1.1.1.1", "1.0.0.1"),
    "NETWORK_WIFI_PROFILE": "TestProfile",
    "NETWORK_ALLOW_RENEW_IP": True,
    "NETWORK_ALLOW_ADAPTER_RESTART": True,
    "NETWORK_ADAPTER_RESTART_LOSS_PCT": 50,
    "NETWORK_QUICK_WAIT_SECONDS": 0,
    "NETWORK_RECOVERY_WAIT_SECONDS": 0,
}

# Marker for "remove this field" in with_field().
MISSING = object()


class RealSystemCallBlocked(AssertionError):
    """Raised if a test reaches a real command or network probe."""


def _blocked(*args, **kwargs):
    raise RealSystemCallBlocked(
        "A test tried to run a real Windows command or network probe. "
        "Mock it instead."
    )


@contextmanager
def pinned_config(**values):
    """Patch config values in every network module that imported them."""
    with ExitStack() as stack:
        for name, value in values.items():
            patched = False
            for module in (controller, network_repair):
                if hasattr(module, name):
                    stack.enter_context(patch.object(module, name, value))
                    patched = True
            if not patched:
                raise AttributeError(f"No network module uses config value {name}")
        yield


@pytest.fixture
def network_test_safety():
    """Block real system calls and pin config for one test."""
    with ExitStack() as stack:
        # Safety net: anything not mocked fails loudly instead of touching Windows.
        stack.enter_context(patch.object(subprocess, "run", _blocked))
        stack.enter_context(patch.object(subprocess, "Popen", _blocked))
        stack.enter_context(patch.object(socket, "create_connection", _blocked))
        stack.enter_context(patch.object(socket, "getaddrinfo", _blocked))
        # Results must not depend on how the test machine is logged in.
        stack.enter_context(
            patch.object(network_repair, "remote_session_detected", return_value=False)
        )
        stack.enter_context(patch.object(controller, "is_admin", return_value=True))
        stack.enter_context(patch.object(network_repair, "is_admin", return_value=True))
        stack.enter_context(pinned_config(**DEFAULT_TEST_CONFIG))
        yield


def _base_diagnostics():
    """A local Wi-Fi adapter with a problem but no evidence for any action yet."""
    return {
        "internet_reachable": True,
        "dns_working": True,
        "packet_loss_pct": 0,
        "problems": ["synthetic test problem"],
        "wifi_radio": "On",
        "adapter_states": [{"name": "Wi-Fi", "status": "Up"}],
        "active_adapters": [{"name": "Wi-Fi", "physical": True, "virtual": False}],
        "target_adapter": {
            "name": "Wi-Fi", "status": "Up", "unique": True, "active": True,
            "physical": True, "dhcp_enabled": True,
            "ipv4_addresses": ["192.0.2.10"], "ipv4_apipa_addresses": [],
            "has_usable_ipv4": True, "internet_reachable": True,
            "packet_loss_pct": 0, "default_gateways": ["192.0.2.1"],
        },
        "independent_connection_available": False,
        "dns_configuration": {
            "adapter": "Wi-Fi", "servers": ["192.0.2.53"],
            "configured_server_reachable": True,
            "dns_managed_by_dhcp": False,
            "configured_dns_matches_fallback": False,
        },
    }


def diagnostics(action):
    """Synthetic monitor output with complete evidence for one action."""
    data = _base_diagnostics()
    target = data["target_adapter"]
    dns = data["dns_configuration"]

    if action == "enable_wifi_radio":
        data.update(wifi_radio="Off", internet_reachable=False, dns_working=False)
    elif action == "enable_network_adapter":
        data.update(internet_reachable=False, dns_working=False,
                    adapter_states=[{"name": "Wi-Fi", "status": "Disabled"}])
    elif action == "reconnect_wifi":
        data.update(internet_reachable=False, dns_working=False,
                    adapter_states=[{"name": "Wi-Fi", "status": "Disconnected"}])
    elif action == "flush_dns":
        # Internet works, DNS fails, but the configured resolver answers directly.
        data.update(dns_working=False)
    elif action == "restore_dns_server":
        # Manually configured resolver is unreachable; DHCP can provide DNS.
        data.update(dns_working=False)
        dns.update(configured_server_reachable=False, dns_managed_by_dhcp=False)
    elif action == "switch_dns_server":
        # DHCP-provided resolver is unreachable; fallback DNS is the remedy.
        data.update(dns_working=False)
        dns.update(configured_server_reachable=False, dns_managed_by_dhcp=True)
    elif action == "renew_ip":
        # DHCP adapter without a usable IPv4 lease (e.g. APIPA).
        data.update(internet_reachable=False, dns_working=False)
        target.update(has_usable_ipv4=False, internet_reachable=False,
                      ipv4_addresses=["169.254.10.20"],
                      ipv4_apipa_addresses=["169.254.10.20"])
    elif action == "restart_network_adapter":
        # Adapter has an address but traffic fails; another link is available.
        data.update(internet_reachable=False, dns_working=False,
                    independent_connection_available=True)
        target.update(internet_reachable=False, packet_loss_pct=100)
    else:
        raise ValueError(f"Unknown network action: {action}")
    return data


def with_field(data, path, value):
    """Return a copy of data with a dotted field set to value (MISSING removes it)."""
    copy = deepcopy(data)
    *parents, last = path.split(".")
    node = copy
    for key in parents:
        node = node[key]
    if value is MISSING:
        node.pop(last, None)
    else:
        node[last] = value
    return copy
