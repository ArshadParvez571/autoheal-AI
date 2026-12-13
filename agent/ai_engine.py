"""Shared AI request layer for AutoHeal decision components (Phase 3).

One place that sends a request to the configured OpenRouter model and turns the
reply into a checked JSON object. It never executes anything: callers receive
data and must still run Python validation and the approval workflow.

Every call returns a plain dict with a ``status``:

- ``completed``      the model replied with a JSON object that passed ``validate``
- ``unavailable``    no AI client is configured (missing API key); no request sent
- ``over_budget``    the prompt is larger than ``MAX_PROMPT_CHARS``; no request sent
- ``failed``         the request raised (network, HTTP, timeout, client error)
- ``invalid_json``   the reply was empty or not a JSON object
- ``invalid_shape``  the JSON object did not match the caller's expected shape

``request_text`` returns the same statuses for free-text replies (no JSON
parsing; an unreadable response is reported as ``failed``).

With ``reraise=True`` a missing client, an oversized prompt or a failed request
raises instead of returning, for callers whose existing ``except`` block already
switches to an offline fallback. A bad reply never raises.

Only ``completed`` carries ``data``. Error details include only the exception
type name, so request errors cannot leak secrets into logs or the dashboard.
The client is passed in by the caller (for example ``agent_controller.client``)
so existing tests that patch that client keep working.

Telemetry: every request appends one metadata-only line to
``logs/ai_telemetry.jsonl`` (purpose, status, model, prompt size, token counts,
latency, whether the reply was cut off, error type). Prompts, replies, targets
and keys are never written. Telemetry never changes a result and never raises.
"""

import json
import logging
import os
import threading
import time
from datetime import datetime
from pathlib import Path


DEFAULT_MODEL = "openai/gpt-4o-mini"
# Token-cost guards. ~4 characters per token: 200k chars is roughly 50k tokens,
# far above normal AutoHeal prompts (5-10k chars), so only runaway input stops.
MAX_PROMPT_CHARS = 200_000
MAX_OUTPUT_TOKENS = 2_000

USABLE_STATUSES = frozenset({"completed"})

_LOGGER = logging.getLogger(__name__)

TELEMETRY_PATH = Path(__file__).resolve().parents[1] / "logs" / "ai_telemetry.jsonl"
TELEMETRY_MAX_BYTES = 5 * 1024 * 1024   # then the file is moved to ai_telemetry.jsonl.1
_TELEMETRY_LOCK = threading.Lock()


def record_telemetry(event):
    """Append one JSON line to the telemetry log. Never raises.

    Callers must pass metadata only (no prompt text, replies, targets or keys).
    """
    try:
        try:
            from monitoring.target_pc import pc_id
            event = {"pc_id": pc_id(), **event}
        except Exception:
            pass
        line = json.dumps({"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), **event},
                          ensure_ascii=False, default=str)
        path = Path(TELEMETRY_PATH)
        with _TELEMETRY_LOCK:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() and path.stat().st_size > TELEMETRY_MAX_BYTES:
                os.replace(path, path.with_name(path.name + ".1"))
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
    except Exception:
        pass


def _was_truncated(response):
    """True only when the API says the reply stopped at the token limit."""
    try:
        return response.choices[0].finish_reason == "length"
    except Exception:
        return False


def _elapsed_ms(started):
    return round((time.perf_counter() - started) * 1000)


def parse_json_object(text):
    """Return the JSON object in an AI reply or raise ValueError.

    Accepts plain JSON, JSON in ```json fences, or JSON surrounded by text
    (the outermost ``{...}`` block). Anything else is rejected.
    """
    if not text:
        raise ValueError("AI returned an empty decision.")

    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`").strip()
        if text.lower().startswith("json"):
            text = text[4:].strip()

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("AI decision did not contain a JSON object.")
        try:
            data = json.loads(text[start:end + 1])
        except json.JSONDecodeError as error:
            raise ValueError(f"AI decision was not valid JSON: {error}")

    if not isinstance(data, dict):
        raise ValueError("AI decision JSON was not an object.")
    return data


def prompt_size(messages):
    """Total characters of message content (the basis of the token budget)."""
    return sum(len(str(item.get("content") or "")) for item in messages or []
               if isinstance(item, dict))


def _usage(response):
    usage = getattr(response, "usage", None)
    values = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = getattr(usage, key, None)
        if isinstance(value, int):
            values[key] = value
    return values or None


def _result(status, purpose, model, chars, *, latency_ms=None, truncated=False, **extra):
    result = {"status": status, "purpose": purpose, "model": model,
              "prompt_chars": chars, "data": None, "error": None,
              "error_type": None, "usage": None}
    result.update(extra)
    try:
        _LOGGER.info("AutoHeal AI request", extra={"ai_request": {
            key: result.get(key) for key in
            ("status", "purpose", "model", "prompt_chars", "error_type", "usage")}})
    except Exception:
        pass
    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
    record_telemetry({
        "event": "ai_request", "purpose": purpose, "status": status, "model": model,
        "prompt_chars": chars, "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "total_tokens": usage.get("total_tokens"), "latency_ms": latency_ms,
        "truncated": bool(truncated), "error_type": result.get("error_type"),
    })
    return result


class AIUnavailableError(RuntimeError):
    """Raised with ``reraise=True`` when no AI client is configured."""


class AIBudgetExceededError(RuntimeError):
    """Raised with ``reraise=True`` when the prompt exceeds ``MAX_PROMPT_CHARS``."""


def _send(llm_client, messages, *, purpose, temperature, max_tokens, model, timeout, reraise,
          extra=None):
    """Send one request. Returns (response, None, latency_ms) or (None, error_result, latency_ms)."""
    chars = prompt_size(messages)
    if llm_client is None:
        failure = _result("unavailable", purpose, model, chars,
                          error="AI decision service is unavailable (no API key configured).")
        if reraise:
            raise AIUnavailableError("OpenRouter client is not configured")
        return None, failure, None
    if chars > MAX_PROMPT_CHARS:
        failure = _result("over_budget", purpose, model, chars,
                          error=f"Prompt is too large ({chars} characters; limit {MAX_PROMPT_CHARS}).")
        if reraise:
            raise AIBudgetExceededError(f"Prompt is too large ({chars} characters).")
        return None, failure, None
    options = {"model": model, "messages": messages, "temperature": temperature,
               "max_tokens": max(1, min(int(max_tokens), MAX_OUTPUT_TOKENS))}
    if timeout is not None:
        options["timeout"] = timeout
    options.update(extra or {})
    started = time.perf_counter()
    try:
        response = llm_client.chat.completions.create(**options)
    except Exception as error:
        failure = _result("failed", purpose, model, chars, latency_ms=_elapsed_ms(started),
                          error_type=type(error).__name__,
                          error=f"AI request failed ({type(error).__name__}).")
        if reraise:
            raise
        return None, failure, None
    return response, None, _elapsed_ms(started)


def _content(response):
    return response.choices[0].message.content


def request_json(llm_client, messages, *, purpose, temperature=0.1, max_tokens=1_000,
                 model=DEFAULT_MODEL, validate=None, timeout=None, reraise=False):
    """Send one chat request and return a checked JSON object (see module docs).

    ``validate(data)`` may return an error string to reject a reply whose JSON
    is valid but has the wrong shape; return None to accept it.
    """
    response, failure, latency_ms = _send(llm_client, messages, purpose=purpose,
                                          temperature=temperature, max_tokens=max_tokens,
                                          model=model, timeout=timeout, reraise=reraise)
    if failure:
        return failure
    chars = prompt_size(messages)
    usage = _usage(response)
    telemetry = {"latency_ms": latency_ms, "truncated": _was_truncated(response)}
    try:
        data = parse_json_object(_content(response))
    except (AttributeError, IndexError, TypeError, ValueError) as error:
        return _result("invalid_json", purpose, model, chars, usage=usage, **telemetry,
                       error_type=type(error).__name__, error=str(error)[:200])

    if validate is not None:
        try:
            problem = validate(data)
        except Exception as error:
            problem = f"Reply check failed ({type(error).__name__})."
        if problem:
            return _result("invalid_shape", purpose, model, chars, usage=usage, **telemetry,
                           error_type="ValueError", error=str(problem)[:200])

    return _result("completed", purpose, model, chars, usage=usage, data=data, **telemetry)


def request_text(llm_client, messages, *, purpose, temperature=0.2, max_tokens=600,
                 model=DEFAULT_MODEL, timeout=None, reraise=False):
    """Send one chat request and return the reply text in ``data`` (may be empty)."""
    response, failure, latency_ms = _send(llm_client, messages, purpose=purpose,
                                          temperature=temperature, max_tokens=max_tokens,
                                          model=model, timeout=timeout, reraise=reraise)
    if failure:
        return failure
    chars = prompt_size(messages)
    try:
        text = _content(response)
    except Exception as error:
        failure = _result("failed", purpose, model, chars, latency_ms=latency_ms,
                          error_type=type(error).__name__,
                          error=f"AI reply could not be read ({type(error).__name__}).")
        if reraise:
            raise
        return failure
    return _result("completed", purpose, model, chars, usage=_usage(response), data=text,
                   latency_ms=latency_ms, truncated=_was_truncated(response))


def request_tool_round(llm_client, messages, *, purpose, tools, tool_choice="auto",
                       temperature=0.2, max_tokens=700, model=DEFAULT_MODEL, timeout=None,
                       reraise=False):
    """One native tool-calling round. ``data`` is the assistant message object.

    The model can only NAME tools from ``tools``; the caller must still dispatch
    each requested name through its own allowlisted, read-only dispatcher.
    """
    response, failure, latency_ms = _send(llm_client, messages, purpose=purpose,
                                          temperature=temperature, max_tokens=max_tokens,
                                          model=model, timeout=timeout, reraise=reraise,
                                          extra={"tools": tools, "tool_choice": tool_choice})
    if failure:
        return failure
    chars = prompt_size(messages)
    try:
        message = response.choices[0].message
    except Exception as error:
        failure = _result("failed", purpose, model, chars, latency_ms=latency_ms,
                          error_type=type(error).__name__,
                          error=f"AI reply could not be read ({type(error).__name__}).")
        if reraise:
            raise
        return failure
    return _result("completed", purpose, model, chars, usage=_usage(response), data=message,
                   latency_ms=latency_ms, truncated=_was_truncated(response))


def reply_is_usable(result):
    return isinstance(result, dict) and result.get("status") in USABLE_STATUSES
