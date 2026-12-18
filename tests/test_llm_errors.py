"""How core.llm classifies failures and the request it sends to LiteLLM."""
import pytest
import requests

from core import llm, llm_limiter


@pytest.fixture(autouse=True)
def _local_limiter(monkeypatch):
    monkeypatch.setenv("LLM_LIMITER", "local")
    monkeypatch.delenv("LLM_DISABLE_THINKING", raising=False)
    llm_limiter.reset_limiter()
    llm.reset_stats()
    yield
    llm_limiter.reset_limiter()


class _Resp:
    def __init__(self, payload=None, status_code=200, headers=None, text=None):
        self._payload = payload or {}
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text if text is not None else str(payload)

    def json(self):
        return self._payload


class _Session:
    def __init__(self, response=None, exc=None):
        self.response, self.exc, self.calls = response, exc, []

    def post(self, url, json=None, headers=None, timeout=None):
        self.calls.append(json)
        if self.exc:
            raise self.exc
        # A list serves one response per attempt, clamped to the last item.
        response = self.response
        if isinstance(response, list):
            response = response[min(len(self.calls) - 1, len(response) - 1)]
        return response


def _cfg(provider="litellm"):
    return llm.LlmConfig(provider, "qwen3.8-flash", "http://litellm:4000/v1", "k", "chat", 60)


def _ok(content="[]", finish="stop"):
    return _Resp({"choices": [{"message": {"content": content}, "finish_reason": finish}]})


def test_litellm_requests_go_without_thinking():
    session = _Session(_ok())
    llm.complete("hi", config=_cfg(), session=session)
    assert session.calls[0]["chat_template_kwargs"] == {"enable_thinking": False}
    assert session.calls[0]["max_tokens"] == 1200


def test_openai_does_not_get_unknown_fields(monkeypatch):
    session = _Session(_ok())
    llm.complete("hi", config=_cfg("openai"), session=session)
    assert "chat_template_kwargs" not in session.calls[0]


def test_thinking_can_be_turned_back_on(monkeypatch):
    monkeypatch.setenv("LLM_DISABLE_THINKING", "0")
    session = _Session(_ok())
    llm.complete("hi", config=_cfg(), session=session)
    assert "chat_template_kwargs" not in session.calls[0]


def test_reasoning_that_eats_max_tokens_is_a_length_error():
    """The reply measured in production on 18-nov-2026."""
    response = _Resp({
        "choices": [{"message": {"content": "", "reasoning_content": "Let me think..."},
                     "finish_reason": "length"}],
        "usage": {"completion_tokens": 800, "completion_tokens_details": {"reasoning_tokens": 800}},
    })
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(response))
    assert err.value.kind == "length"
    assert "reasoning_tokens=800" in str(err.value)
    # 1200 tokens have room to grow (-> 2400): one expanded retry, still
    # truncated, then fallback to the caller.
    assert llm.stats_snapshot() == {"calls": 2, "length_expanded_retry": 1, "fail.length": 1}


def test_length_error_at_the_ceiling_fails_without_retry(monkeypatch):
    # Production ceiling is 4000: doubling clamps to the same value, so the
    # retry would resend the identical request. Fail straight to fallback.
    monkeypatch.setenv("LLM_MAX_TOKENS", "4000")
    response = _Resp({"choices": [{"message": {"content": ""}, "finish_reason": "length"}]})
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(response))
    assert err.value.kind == "length"
    assert llm.stats_snapshot() == {"calls": 1, "fail.length": 1}


def test_length_error_retry_succeeds_on_the_second_attempt():
    truncated = _Resp({"choices": [{"message": {"content": ""}, "finish_reason": "length"}]})
    session = _Session([truncated, _ok("[]")])
    text = llm.complete("hi", config=_cfg(), session=session)
    assert text == "[]"
    assert llm.stats_snapshot() == {"calls": 2, "length_expanded_retry": 1, "ok": 1}


def test_cut_json_is_a_length_error_not_a_parse_error():
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(_ok('[{"cve_id": "CVE-2026-1', "length")))
    assert err.value.kind == "length"


def test_empty_content_with_stop_is_empty():
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(_ok("", "stop")))
    assert err.value.kind == "empty"
    assert isinstance(err.value, llm.LlmConfigError)  # old callers still catch it


def test_429_carries_retry_after():
    response = _Resp(status_code=429, headers={"retry-after": "7"},
                     text='{"error": "Rate limit reached. Please retry shortly."}')
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(response))
    assert (err.value.kind, err.value.retry_after, err.value.status) == ("rate_limit", 7.0, 429)


def test_concurrency_limit_message_is_rate_limit_whatever_the_status():
    response = _Resp(status_code=500, text="qwen3.6 concurrency limit: max 5 simultaneous requests")
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(response))
    assert err.value.kind == "rate_limit"


def test_read_timeout_and_connection_errors_are_classified():
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(exc=requests.ReadTimeout("read timed out")))
    assert err.value.kind == "timeout"
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=_cfg(), session=_Session(exc=requests.ConnectionError("refused")))
    assert err.value.kind == "connection"
    assert llm.stats_snapshot() == {"calls": 2, "fail.timeout": 1, "fail.connection": 1}


def test_retry_after_parsing():
    from datetime import datetime, timezone

    now = datetime(2026, 11, 18, 10, 0, 0, tzinfo=timezone.utc)
    assert llm.parse_retry_after("12", now) == 12.0
    assert llm.parse_retry_after("Wed, 18 Nov 2026 10:00:30 GMT", now) == 30.0
    assert llm.parse_retry_after("garbage", now) is None
    assert llm.parse_retry_after(None, now) is None


def test_error_kind_of_foreign_exceptions():
    import json

    assert llm.error_kind(TimeoutError()) == "timeout"
    assert llm.error_kind(json.JSONDecodeError("x", "", 0)) == "invalid_json"
    assert llm.error_kind(RuntimeError("boom")) == "other"
