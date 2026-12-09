"""Repair Discovery store: AI ideas for NEW repairs, never executable (Phase 6).

When no registered repair fits, the AI may describe an idea for a repair that
AutoHeal does not implement yet. Ideas are stored as plain text for a developer
to review. They are never added to the Repair Capability Registry, never get an
approval request and can never run. Becoming executable requires a developer
to implement, test and register the repair by hand.

Ideas carrying command-like fields are rejected outright, and descriptions are
stored as text only (nothing in this module or elsewhere executes them).
"""

import hashlib
import json
import re
import tempfile
import time
from pathlib import Path

from agent import ai_engine
from healing.repair_registry import DOMAINS, is_registered_repair


DISCOVERY_PATH = Path(__file__).resolve().parents[1] / "logs" / "repair_discoveries.json"
MAX_ENTRIES = 200
MAX_IDEAS_PER_REQUEST = 3
RISKS = ("low", "medium", "high")
_FORBIDDEN_KEYS = {"command", "commands", "script", "powershell", "shell", "code",
                   "executor", "args", "arguments", "exec", "cmd"}
_RESERVED = {"manual_review", "no_action", "network_heal"}


def _slug(title):
    return re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:60]


def _text(value, limit):
    return value.strip()[:limit] if isinstance(value, str) else ""


def normalize_idea(idea, domain):
    """Return ``(entry, None)`` for an acceptable idea, else ``(None, reason)``."""
    if not isinstance(idea, dict):
        return None, "idea is not an object"
    bad = sorted(key for key in idea if str(key).lower() in _FORBIDDEN_KEYS)
    if bad:
        return None, "command-like fields are not accepted: " + ", ".join(bad)
    domain = idea.get("domain") or domain
    if domain not in DOMAINS:
        return None, f"unknown domain {domain!r}"
    title = _text(idea.get("title"), 80)
    rationale = _text(idea.get("rationale"), 600)
    if len(title) < 3 or not rationale:
        return None, "a title and a rationale are required"
    slug = _slug(title)
    if not slug or slug in _RESERVED or is_registered_repair(slug):
        return None, "the name collides with an existing or reserved repair"
    risk = idea.get("risk") if idea.get("risk") in RISKS else "high"
    entry_id = hashlib.sha256(f"{domain}|{slug}".encode("utf-8")).hexdigest()[:16]
    return {
        "id": entry_id, "domain": domain, "title": title, "slug": slug,
        "rationale": rationale, "evidence_summary": _text(idea.get("evidence"), 600),
        "risk": risk, "proposed_by": "ai", "status": "proposed",
        "implementation_status": "not_implemented",
        "executable": False, "occurrences": 1,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }, None


def load_discoveries(path=None):
    path = Path(path or DISCOVERY_PATH)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data if isinstance(data, list) else []
    # Whatever is on disk, a discovery is never executable.
    return [{**item, "executable": False} for item in items if isinstance(item, dict)]


def _issue_record(issue):
    """Descriptive identity of the finding an idea was suggested for (text only)."""
    if not isinstance(issue, dict) or not isinstance(issue.get("issue_id"), str):
        return None
    return {key: _text(issue.get(key), 300) for key in ("issue_id", "category", "target", "issue")}


def _evidence_refs(refs):
    """Keep only validated ``{"tool", "path"}`` evidence references, as text."""
    return [{"tool": _text(ref.get("tool"), 80), "path": _text(ref.get("path"), 200)}
            for ref in (refs or [])[:10]
            if isinstance(ref, dict) and isinstance(ref.get("tool"), str) and isinstance(ref.get("path"), str)]


def discoveries_for_issue(issue_id, path=None):
    """Stored ideas already suggested for this exact finding."""
    return [item for item in load_discoveries(path)
            if any(record.get("issue_id") == issue_id for record in item.get("issues") or []
                   if isinstance(record, dict))]


def record_discoveries(ideas, domain, path=None, *, issue=None, evidence_refs=None):
    """Validate and store ideas. Returns ``{"recorded", "rejected", "duplicates"}``.

    ``issue`` / ``evidence_refs`` are descriptive only. The same idea for the
    same finding is not counted twice; the same idea for a new finding adds
    that finding to the existing entry instead of creating a duplicate.
    """
    path = Path(path or DISCOVERY_PATH)
    existing = {item.get("id"): item for item in load_discoveries(path)}
    issue = _issue_record(issue)
    refs = _evidence_refs(evidence_refs)
    recorded, rejected, duplicates = [], [], []
    for idea in list(ideas or [])[:MAX_IDEAS_PER_REQUEST]:
        entry, reason = normalize_idea(idea, domain)
        if entry is None:
            rejected.append({"idea": str(idea)[:120], "reason": reason})
            continue
        if entry["id"] in existing:
            stored = existing[entry["id"]]
            known = [record.get("issue_id") for record in stored.get("issues") or []
                     if isinstance(record, dict)]
            if issue is not None and issue["issue_id"] in known:
                duplicates.append(stored)          # same idea, same finding: unchanged
                continue
            stored["occurrences"] = int(stored.get("occurrences", 1)) + 1
            if issue is not None:
                stored["issues"] = [*(stored.get("issues") or []), issue][-20:]
            entry = stored
        else:
            entry["issues"] = [issue] if issue is not None else []
            entry["evidence_refs"] = refs
            existing[entry["id"]] = entry
        recorded.append(entry)
    if recorded:
        items = list(existing.values())[-MAX_ENTRIES:]
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         delete=False, suffix=".tmp") as handle:
            json.dump(items, handle, indent=2, ensure_ascii=False)
            temporary = Path(handle.name)
        temporary.replace(path)
    return {"recorded": recorded, "rejected": rejected, "duplicates": duplicates}


def is_executable(_name):
    """Discoveries are never executable; only the registry defines repairs."""
    return False


def _ideas_shape(data):
    ideas = data.get("ideas")
    if not isinstance(ideas, list):
        return "Reply must contain an 'ideas' list."
    return None


def request_discoveries(llm_client, domain, context):
    """Ask the AI for up to 3 new-repair ideas. Returns a list (empty on any failure)."""
    prompt = (
        "AutoHeal AI could not fix this problem with any of its implemented repairs.\n"
        f"Domain: {domain}\nContext: {json.dumps(context, ensure_ascii=False, default=str)[:6000]}\n\n"
        "Suggest at most 3 ideas for NEW safe, reversible repairs a developer could implement. "
        "Describe them in words only. Do not include commands, scripts or code.\n"
        f'Return only JSON: {{"ideas": [{{"domain": "one of {"|".join(DOMAINS)}", '
        '"title": "...", "rationale": "...", "evidence": "...", "risk": "low|medium|high"}]}'
    )
    reply = ai_engine.request_json(
        llm_client, [{"role": "system", "content": "You propose repair ideas as text. JSON only."},
                     {"role": "user", "content": prompt}],
        purpose="repair_discovery", temperature=0.2, max_tokens=600, validate=_ideas_shape)
    return reply["data"]["ideas"] if reply.get("status") == "completed" else []
