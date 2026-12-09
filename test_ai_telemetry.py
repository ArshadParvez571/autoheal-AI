"""AI telemetry: one metadata-only line per AI request and per repair decision.

conftest.py points ai_engine.TELEMETRY_PATH at a temp file for every test, and the
AI client here is a fake, so nothing reaches the real model or the real log.
"""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import ai_engine, decision_engine

SECRET_PROMPT = "PROMPT-TEXT-MUST-NOT-BE-LOGGED"
SECRET_REPLY = "REPLY-TEXT-MUST-NOT-BE-LOGGED"


def _response(content='{"ok": true}', finish_reason="stop", usage=(120, 30, 150)):
    message = SimpleNamespace(content=content, tool_calls=None)
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message, finish_reason=finish_reason)],
        usage=SimpleNamespace(prompt_tokens=usage[0], completion_tokens=usage[1],
                              total_tokens=usage[2]))


class FakeClient:
    def __init__(self, response=None, error=None):
        self.calls = 0
        self._response, self._error = response, error
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **options):
        self.calls += 1
        if self._error:
            raise self._error
        return self._response


MESSAGES = [{"role": "user", "content": SECRET_PROMPT}]


def _lines():
    path = Path(ai_engine.TELEMETRY_PATH)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_tests_never_use_the_real_log_file():
    real = Path(ai_engine.__file__).resolve().parents[1] / "logs" / "ai_telemetry.jsonl"
    assert Path(ai_engine.TELEMETRY_PATH).resolve() != real


def test_completed_json_request_records_tokens_and_latency_only():
    client = FakeClient(_response(content=json.dumps({"answer": SECRET_REPLY})))
    result = ai_engine.request_json(client, MESSAGES, purpose="unit_test")
    assert result["status"] == "completed"
    [line] = _lines()
    assert line["event"] == "ai_request"
    assert line["purpose"] == "unit_test" and line["status"] == "completed"
    assert line["model"] == ai_engine.DEFAULT_MODEL
    assert (line["prompt_tokens"], line["completion_tokens"], line["total_tokens"]) == (120, 30, 150)
    assert isinstance(line["latency_ms"], int) and line["latency_ms"] >= 0
    assert line["truncated"] is False and line["error_type"] is None
    raw = Path(ai_engine.TELEMETRY_PATH).read_text(encoding="utf-8")
    assert SECRET_PROMPT not in raw and SECRET_REPLY not in raw


def test_result_shape_is_unchanged_by_telemetry():
    result = ai_engine.request_json(FakeClient(_response()), MESSAGES, purpose="unit_test")
    assert set(result) == {"status", "purpose", "model", "prompt_chars", "data", "error",
                           "error_type", "usage"}


def test_cut_off_reply_is_flagged_without_changing_the_result():
    client = FakeClient(_response(content="partial text", finish_reason="length"))
    result = ai_engine.request_text(client, MESSAGES, purpose="unit_test")
    assert result["status"] == "completed" and result["data"] == "partial text"
    assert _lines()[0]["truncated"] is True


def test_invalid_json_and_invalid_shape_are_recorded():
    ai_engine.request_json(FakeClient(_response(content="not json")), MESSAGES, purpose="a")
    ai_engine.request_json(FakeClient(_response()), MESSAGES, purpose="b",
                           validate=lambda data: "wrong shape")
    assert [line["status"] for line in _lines()] == ["invalid_json", "invalid_shape"]


def test_missing_client_is_recorded_even_when_reraised():
    assert ai_engine.request_text(None, MESSAGES, purpose="a")["status"] == "unavailable"
    with pytest.raises(ai_engine.AIUnavailableError):
        ai_engine.request_text(None, MESSAGES, purpose="b", reraise=True)
    assert [(line["purpose"], line["status"]) for line in _lines()] == [
        ("a", "unavailable"), ("b", "unavailable")]


def test_failed_request_records_error_type_and_still_reraises():
    client = FakeClient(error=TimeoutError("api key sk-should-not-appear"))
    assert ai_engine.request_json(client, MESSAGES, purpose="a")["status"] == "failed"
    with pytest.raises(TimeoutError):
        ai_engine.request_json(client, MESSAGES, purpose="b", reraise=True)
    lines = _lines()
    assert [line["status"] for line in lines] == ["failed", "failed"]
    assert all(line["error_type"] == "TimeoutError" for line in lines)
    assert all(isinstance(line["latency_ms"], int) for line in lines)
    assert "sk-should-not-appear" not in Path(ai_engine.TELEMETRY_PATH).read_text(encoding="utf-8")


def test_over_budget_prompt_is_recorded_without_sending():
    client = FakeClient(_response())
    big = [{"role": "user", "content": "x" * (ai_engine.MAX_PROMPT_CHARS + 1)}]
    assert ai_engine.request_text(client, big, purpose="a")["status"] == "over_budget"
    assert client.calls == 0
    assert _lines()[0]["status"] == "over_budget"


def test_tool_round_is_recorded():
    result = ai_engine.request_tool_round(FakeClient(_response()), MESSAGES, purpose="tools",
                                          tools=[])
    assert result["status"] == "completed"
    assert _lines()[0]["purpose"] == "tools"


def test_unwritable_log_never_breaks_an_ai_call(tmp_path):
    folder_not_file = tmp_path / "is_a_directory"
    folder_not_file.mkdir()
    with patch.object(ai_engine, "TELEMETRY_PATH", folder_not_file):
        result = ai_engine.request_json(FakeClient(_response()), MESSAGES, purpose="unit_test")
    assert result["status"] == "completed"


def test_record_telemetry_never_raises_on_unserializable_or_bad_input():
    ai_engine.record_telemetry({"event": "x", "value": object()})   # default=str handles it
    with patch.object(ai_engine, "TELEMETRY_PATH", None):
        ai_engine.record_telemetry({"event": "y"})                  # bad path: swallowed
    assert _lines()[0]["event"] == "x"


def test_large_log_is_rotated_once_it_passes_the_limit():
    path = Path(ai_engine.TELEMETRY_PATH)
    path.write_text("old\n" * 10, encoding="utf-8")
    with patch.object(ai_engine, "TELEMETRY_MAX_BYTES", 10):
        ai_engine.record_telemetry({"event": "new"})
    assert path.with_name(path.name + ".1").read_text(encoding="utf-8").startswith("old")
    assert [line["event"] for line in _lines()] == ["new"]


# ---------- repair decisions (proposal vs Python's final decision) ----------

def _entry(original, final, source="ai", status="blocked", gate=False):
    return {"decision_source": source, "status": status,
            "validation": {"original_action": original, "final_action": final,
                           "changed": original != final},
            "safety_gate": {"passed": gate},
            "proposal": {"selected_action": original, "target_process": "secret-target.exe"},
            "decision": {"selected_action": final}}


def test_decide_records_what_ai_proposed_and_what_python_allowed():
    entries = [_entry("reduce_process_priority", "manual_review"),
               _entry("temp_cleanup", "temp_cleanup", status="awaiting_approval", gate=True)]
    with patch.object(decision_engine.agent_controller, "decide_healing_actions",
                      return_value=[{}]), \
         patch.object(decision_engine, "review", return_value=entries):
        result = decision_engine.decide("console", {"issues": []}, [])
    assert result["executed"] is False
    lines = [line for line in _lines() if line["event"] == "repair_decision"]
    assert [(l["proposed_action"], l["final_action"], l["changed_by_validation"])
            for l in lines] == [("reduce_process_priority", "manual_review", True),
                                ("temp_cleanup", "temp_cleanup", False)]
    assert lines[1]["status"] == "awaiting_approval" and lines[1]["safety_gate_passed"] is True
    assert all(l["domain"] == "console" and l["decision_source"] == "ai" for l in lines)
    assert "secret-target.exe" not in Path(ai_engine.TELEMETRY_PATH).read_text(encoding="utf-8")


def test_malformed_decision_entry_does_not_break_decide():
    with patch.object(decision_engine.agent_controller, "decide_healing_actions",
                      return_value=[{}]), \
         patch.object(decision_engine, "review", return_value=[{"proposal": {}}]):
        result = decision_engine.decide("console", {"issues": []}, [])
    assert result["decisions"] == [{"proposal": {}}]


def test_review_alone_records_nothing():
    """Approval-time revalidation (no AI) must not be counted as an AI decision."""
    decision_engine.review("console", [{"issue": "High CPU Usage",
                                        "selected_action": "manual_review"}], {"issues": []}, [])
    assert _lines() == []
