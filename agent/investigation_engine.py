"""Bounded AI investigation planner (Phase 4).

The AI may ask for MORE read-only evidence before a repair decision is made.
It never runs anything itself and never decides a repair here:

1. The caller first collects baseline evidence with the existing fixed map
   (deterministic Python, no AI). That baseline is always kept.
2. The model sees the finding and the evidence so far, and may request extra
   tools by name from ``allowed_tools`` only (names, never arguments).
3. Python checks every requested name, runs allowed tools through the caller's
   ``run_tool`` (the existing allowlisted dispatcher), and repeats for at most
   ``max_rounds`` rounds and ``max_tool_calls`` extra tools.

Unknown, not-allowed or malformed requests are refused and recorded. If the AI
is unavailable or its reply is unusable, the result is the baseline only with
``source: "fixed_map"`` (so it is never labelled as an AI investigation).
Python validation, approval and execution happen later and are unchanged.
"""

import json

from agent import ai_engine


MAX_ROUNDS = 2
MAX_TOOL_CALLS = 3
MAX_EVIDENCE_CHARS = 6_000      # per tool result shown to the planner

SOURCE_AI = "ai_planned"        # the model reviewed the evidence (and may have added tools)
SOURCE_FIXED = "fixed_map"      # deterministic baseline only; no usable AI reply


def _plan_shape(data):
    """Reply check for ``ai_engine.request_json``: return an error or None."""
    requests = data.get("tool_requests")
    if not isinstance(requests, list):
        return "Reply must contain a 'tool_requests' list."
    if "done" in data and not isinstance(data["done"], bool):
        return "'done' must be true or false."
    return None


def _trimmed(value):
    text = json.dumps(value, ensure_ascii=False, default=str)
    if len(text) <= MAX_EVIDENCE_CHARS:
        return text
    return text[:MAX_EVIDENCE_CHARS] + " ...[trimmed]"


def _messages(context, evidence, allowed_tools, remaining):
    tools = [{"name": name, "purpose": purpose} for name, purpose in allowed_tools.items()]
    collected = "\n".join(f"- {item.get('tool')}: {_trimmed(item.get('result'))}"
                          for item in evidence) or "- (none)"
    prompt = (
        "You are planning a read-only investigation for AutoHeal AI on Windows.\n"
        "Decide whether more evidence is needed before a repair decision is made.\n"
        "You cannot run commands and you do not choose repairs here.\n\n"
        f"FINDING:\n{json.dumps(context, ensure_ascii=False, default=str)}\n\n"
        f"EVIDENCE ALREADY COLLECTED:\n{collected}\n\n"
        f"TOOLS YOU MAY REQUEST (read-only, no arguments):\n{json.dumps(tools)}\n\n"
        f"You may request at most {remaining} more tool(s). Request a tool only if its "
        "evidence could change the diagnosis. Never request a tool already collected.\n"
        'Return only JSON: {"tool_requests": ["tool_name"], "done": true|false, '
        '"reasoning": "one short sentence"}'
    )
    return [{"role": "system", "content": "You request read-only evidence. Reply with JSON only."},
            {"role": "user", "content": prompt}]


def _safe_run(run_tool, name):
    try:
        result = run_tool(name)
    except Exception as error:
        return {"status": "failed", "tool": name, "reason": f"{type(error).__name__}"}
    return result if isinstance(result, dict) else {"status": "failed", "tool": name,
                                                    "reason": "Tool returned no result."}


def plan_investigations(llm_client, *, context, baseline, allowed_tools, run_tool,
                        purpose="investigation_plan", max_rounds=MAX_ROUNDS,
                        max_tool_calls=MAX_TOOL_CALLS):
    """Return baseline evidence plus any extra evidence the AI justified.

    ``allowed_tools`` maps tool name -> purpose text; nothing else can run.
    ``run_tool(name)`` runs one allowed tool and returns its result dict.
    """
    baseline = [item for item in (baseline or []) if isinstance(item, dict)]
    allowed_tools = dict(allowed_tools or {})
    evidence = list(baseline)
    collected = {item.get("tool") for item in evidence}
    plan = {
        "source": SOURCE_FIXED, "baseline_tools": [item.get("tool") for item in baseline],
        "ai_requested_tools": [], "refused_tools": [], "rounds": 0, "tool_calls": 0,
        "ai_calls": 0, "stop_reason": None, "reasoning": None, "ai_status": None,
    }

    for _round in range(max(0, int(max_rounds))):
        remaining = max_tool_calls - plan["tool_calls"]
        if remaining <= 0:
            plan["stop_reason"] = "tool_limit"
            break
        reply = ai_engine.request_json(
            llm_client, _messages(context, evidence, allowed_tools, remaining),
            purpose=purpose, temperature=0.1, max_tokens=300, validate=_plan_shape)
        plan["ai_calls"] += 1
        plan["ai_status"] = reply.get("status")
        if reply.get("status") != "completed":
            plan["stop_reason"] = f"ai_{reply.get('status')}"
            break
        plan["source"] = SOURCE_AI
        plan["rounds"] += 1
        data = reply["data"]
        if isinstance(data.get("reasoning"), str):
            plan["reasoning"] = data["reasoning"][:300]

        ran_any = False
        for name in data["tool_requests"]:
            if not isinstance(name, str) or name not in allowed_tools:
                plan["refused_tools"].append({"tool": str(name)[:80], "reason": "not_allowed"})
                continue
            if name in collected:
                continue                     # already collected: reuse, never rerun
            if plan["tool_calls"] >= max_tool_calls:
                plan["refused_tools"].append({"tool": name, "reason": "tool_limit"})
                continue
            evidence.append({"tool": name, "result": _safe_run(run_tool, name)})
            collected.add(name)
            plan["ai_requested_tools"].append(name)
            plan["tool_calls"] += 1
            ran_any = True

        if data.get("done") is True or not ran_any:
            plan["stop_reason"] = "ai_done" if data.get("done") is True else "no_new_requests"
            break
    else:
        plan["stop_reason"] = plan["stop_reason"] or "round_limit"

    if plan["source"] == SOURCE_FIXED:
        # No usable AI reply: drop any partial state and keep the baseline only.
        evidence = list(baseline)
    plan["status"] = "completed"
    return {"investigations": evidence, "plan": plan}
