"""The Groq adapter against httpx's in-process MockTransport: no network, no key."""

import json

import httpx
import pytest

from vigil.analyst.client import GROQ_URL, MAX_COMPLETION_TOKENS, GroqClient, LLMError


def client_with(handler):
    return GroqClient("gsk_test", "openai/gpt-oss-120b", http=httpx.Client(transport=httpx.MockTransport(handler)))


def ok_body(content='{"a": 1}', **extra):
    return {"id": "x", "model": "openai/gpt-oss-120b", "choices": [{"message": {"role": "assistant",
            "content": content}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1200,
            "completion_tokens": 340, "total_tokens": 1540}, **extra}


def test_request_shape_and_reply_parsing():
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=ok_body())

    reply = client_with(handler).complete("SYS", "USER", timeout=5)
    assert seen["url"] == GROQ_URL and seen["auth"] == "Bearer gsk_test"
    body = seen["body"]
    assert body["model"] == "openai/gpt-oss-120b"
    assert body["messages"] == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}]
    assert body["response_format"] == {"type": "json_object"}
    assert body["temperature"] == 0 and body["max_completion_tokens"] == MAX_COMPLETION_TOKENS
    assert "tools" not in body  # the model gets no tools
    assert (reply.text, reply.input_tokens, reply.output_tokens) == ('{"a": 1}', 1200, 340)


@pytest.mark.parametrize("status,reason,retryable", [
    (401, "provider_error", False),
    (403, "provider_error", False),
    (400, "provider_error", False),
    (404, "provider_error", False),
    (413, "provider_error", False),
    (429, "rate_limited", True),
    (498, "provider_error", True),
    (500, "provider_error", True),
    (502, "provider_error", True),
    (503, "provider_error", True),
])
def test_status_mapping(status, reason, retryable):
    def handler(request):
        return httpx.Response(status, json={"error": {"message": "nope", "type": "x"}}, headers={"retry-after": "2"})

    with pytest.raises(LLMError) as err:
        client_with(handler).complete("s", "u", 5)
    e = err.value
    assert (e.reason, e.retryable, e.status, e.retry_after, e.detail) == (reason, retryable, status, 2.0, "nope")
    assert "gsk_test" not in str(e)


def test_timeout_and_network_errors():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def down(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LLMError) as err:
        client_with(slow).complete("s", "u", 5)
    assert (err.value.reason, err.value.retryable) == ("timeout", True)
    with pytest.raises(LLMError) as err:
        client_with(down).complete("s", "u", 5)
    assert (err.value.reason, err.value.retryable) == ("provider_error", True)


def test_odd_but_successful_responses():
    no_content = client_with(lambda r: httpx.Response(200, json=ok_body(content=None))).complete("s", "u", 5)
    assert no_content.text == ""  # then rejected by validation as invalid_json
    no_usage = ok_body()
    no_usage.pop("usage")
    reply = client_with(lambda r: httpx.Response(200, json=no_usage)).complete("s", "u", 5)
    assert reply.input_tokens is None and reply.output_tokens is None
    with pytest.raises(LLMError) as err:
        client_with(lambda r: httpx.Response(200, text="<html>")).complete("s", "u", 5)
    assert err.value.reason == "provider_error"


def test_needs_key_and_model():
    with pytest.raises(ValueError):
        GroqClient("", "m")
    with pytest.raises(ValueError):
        GroqClient("k", "")
