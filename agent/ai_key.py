"""This install's OpenRouter API key: check, save, remove and apply it.

The key lives only in this AutoHeal folder's .env file, on this PC. It is never
returned, logged or shown again after saving; callers only learn whether a key
is saved and whether the AI client is on. Applying a key rebuilds the existing
module-level AI clients, so AI turns on without restarting AutoHeal.
"""

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path


KEY_NAME = "OPENROUTER_API_KEY"
ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
BASE_URL = "https://openrouter.ai/api/v1"
CHECK_URL = f"{BASE_URL}/key"          # returns key info; costs nothing
# Letters, digits, - _ . only: blocks spaces/newlines that could inject other .env lines.
KEY_PATTERN = re.compile(r"^[A-Za-z0-9_\-.]{20,300}$")
_LINE = re.compile(rf"^\s*(export\s+)?{KEY_NAME}\s*=")


def valid_key_format(key):
    return isinstance(key, str) and bool(KEY_PATTERN.fullmatch(key.strip()))


def _read_lines(path):
    try:
        return Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []


def saved_key_present(path=None):
    """True when this install's .env has a non-empty key (the key itself is not returned)."""
    for line in _read_lines(path or ENV_PATH):
        if _LINE.match(line):
            value = line.split("=", 1)[1].strip().strip("'\"")
            if value:
                return True
    return False


def _write_lines(path, lines):
    path = Path(path)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8")
    os.replace(temp, path)


def _clients():
    from agent import agent_controller
    from diagnosis import ai_diagnosis
    return (agent_controller, ai_diagnosis)


def apply_key(key):
    """Rebuild the AI clients with this key (None turns AI off). Returns True when AI is on."""
    from openai import OpenAI
    client = OpenAI(base_url=BASE_URL, api_key=key) if key else None
    for module in _clients():
        module.client = client
        module.api_key = key or None
    return client is not None


def ai_enabled():
    from agent import agent_controller
    return agent_controller.client is not None


def check_key(key, *, opener=urllib.request.urlopen, timeout=10):
    """Ask OpenRouter whether the key works, without spending credit.

    Returns {"status": "valid" | "invalid" | "unreachable", "message": ...}.
    The key is only sent to OpenRouter, in the Authorization header.
    """
    if not valid_key_format(key):
        return {"status": "invalid", "message": "This does not look like an API key (letters, digits, - _ . only)."}
    request = urllib.request.Request(CHECK_URL, headers={"Authorization": f"Bearer {key.strip()}"})
    try:
        with opener(request, timeout=timeout) as response:
            json.loads(response.read().decode("utf-8") or "{}")
        return {"status": "valid", "message": "OpenRouter accepted the key."}
    except urllib.error.HTTPError as error:
        if error.code in {401, 403}:
            return {"status": "invalid", "message": "OpenRouter rejected this key. Check it at openrouter.ai/keys."}
        return {"status": "unreachable", "message": f"OpenRouter could not check the key right now (HTTP {error.code})."}
    except (urllib.error.URLError, OSError, ValueError) as error:
        return {"status": "unreachable",
                "message": f"Could not reach OpenRouter to check the key ({type(error).__name__})."}


def save_key(key, path=None):
    """Save the key to this install's .env (other lines kept) and turn AI on."""
    if not valid_key_format(key):
        raise ValueError("Not a valid API key format.")
    key = key.strip()
    path = Path(path or ENV_PATH)
    lines = [line for line in _read_lines(path) if not _LINE.match(line)]
    lines.append(f"{KEY_NAME}={key}")
    _write_lines(path, lines)
    os.environ[KEY_NAME] = key
    return apply_key(key)


def remove_key(path=None):
    """Remove the key from this install's .env and turn AI off."""
    path = Path(path or ENV_PATH)
    if path.exists():
        lines = [line for line in _read_lines(path) if not _LINE.match(line)]
        lines.append(f"{KEY_NAME}=")
        _write_lines(path, lines)
    os.environ.pop(KEY_NAME, None)
    apply_key(None)
    return False


def check_and_save(key, path=None, *, opener=urllib.request.urlopen):
    """Dashboard flow: never save a rejected key; save with a note when OpenRouter is unreachable."""
    result = check_key(key, opener=opener)
    if result["status"] == "invalid":
        return {**result, "saved": False}
    save_key(key, path)
    note = "" if result["status"] == "valid" else " It was saved, but will be checked on first use."
    return {**result, "saved": True, "message": result["message"] + note}
