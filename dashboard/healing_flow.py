"""Small pure helpers for the dashboard's single use repair confirmation."""


def has_valid_heal_confirmation(pending, session_state):
    """Return true only when a staged repair has its explicit checkbox set."""
    if not isinstance(pending, dict) or not pending.get("confirmation_id"):
        return False
    key = pending.get("confirmation_key")
    return bool(key and session_state.get(key, False))
