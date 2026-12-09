"""Read-only evidence for Winsock catalog and WMI repository problems.

Network stack  A TCP loopback self-test (127.0.0.1 only, no traffic leaves the
               PC, nothing is changed) fails with a Winsock provider error
               (10104/10105/10106), the classic sign of a damaged Winsock
               catalog. Other socket errors (e.g. port exhaustion) never qualify.
WMI            Monitor errors that contain WMI repository error markers.
               Only a suspicion: the healer's read-only
               ``winmgmt /verifyrepository`` decides.
"""

import socket

NETWORK_STACK_CATEGORY = "Network stack"
NETWORK_STACK_TARGET = "Winsock catalog"
WMI_CATEGORY = "WMI"
WMI_TARGET = "WMI repository"
WINSOCK_CORRUPTION_ERRORS = frozenset({10104, 10105, 10106})
WMI_ERROR_MARKERS = ("0x80041010", "0x8004100e", "0x80041014", "invalid namespace",
                     "wmi repository", "0x80041033")


def loopback_self_test(timeout=2.0):
    """Connect to a temporary listener on 127.0.0.1. Read-only for the system."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(timeout)
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as client:
                connection, _ = server.accept()
                with connection:
                    client.sendall(b"autoheal")
                    received = connection.recv(16)
        return {"loopback_ok": received == b"autoheal", "winsock_error": None, "error": None}
    except OSError as error:
        return {"loopback_ok": False, "winsock_error": getattr(error, "winerror", None),
                "error": f"{type(error).__name__}: {str(error)[:200]}"}


def diagnose_network_stack(stack):
    stack = stack if isinstance(stack, dict) else {}
    if stack.get("loopback_ok") is not False:
        return None
    code = stack.get("winsock_error")
    return {
        "category": NETWORK_STACK_CATEGORY, "target": NETWORK_STACK_TARGET,
        "status": "loopback_failed", "winsock_error": code, "error": stack.get("error"),
        "diagnosis": (f"A local loopback connection test failed ({stack.get('error') or 'unknown error'})."
                      + (" This error means a Winsock provider could not load, which usually indicates a "
                         "damaged Winsock catalog." if code in WINSOCK_CORRUPTION_ERRORS else
                         " This error does not specifically indicate Winsock catalog damage.")),
    }


def winsock_reset_is_justified(finding):
    return (isinstance(finding, dict) and finding.get("category") == NETWORK_STACK_CATEGORY
            and finding.get("target") == NETWORK_STACK_TARGET
            and finding.get("winsock_error") in WINSOCK_CORRUPTION_ERRORS)


def diagnose_wmi(report_errors):
    hits = [str(item)[:300] for item in report_errors or []
            if any(marker in str(item).lower() for marker in WMI_ERROR_MARKERS)]
    if not hits:
        return None
    return {
        "category": WMI_CATEGORY, "target": WMI_TARGET, "status": "wmi_errors_reported",
        "wmi_errors": hits[:5],
        "diagnosis": ("Monitoring queries reported WMI errors that can mean the WMI repository is "
                      "damaged. A read-only consistency check runs before any repair."),
    }


def wmi_repair_is_justified(finding):
    return (isinstance(finding, dict) and finding.get("category") == WMI_CATEGORY
            and finding.get("target") == WMI_TARGET and bool(finding.get("wmi_errors")))
