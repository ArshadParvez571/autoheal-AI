"""Small, safe formatters for dashboard-only evidence presentation."""


def investigation_status(result):
    """Return an investigation display status for any recorded result shape."""
    if isinstance(result, dict):
        status = result.get("status")
        if status is not None and status != "":
            return status
    return "recorded"
