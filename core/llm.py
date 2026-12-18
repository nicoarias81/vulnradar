"""
Configurable LLM client (provider + model).

LiteLLM proxy (alias: litellm) is the default in this repo:
POST http://127.0.0.1:4000/v1/chat/completions, key LITELLM_API_KEY.

xAI (aliases: x, grok, spacexai) uses the Responses API documented at
https://docs.x.ai — POST https://api.x.ai/v1/responses, key XAI_API_KEY.

Pytest does not hit the network: tests mock HTTP. Live smoke:
`python -m core.llm`.
"""
from __future__ import annotations

import os
import threading
from collections import Counter
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

import requests
import yaml

from core.db import REPO_ROOT

try:
    from dotenv import load_dotenv

    load_dotenv(REPO_ROOT / ".env")
except ImportError:  # pragma: no cover
    pass

CONFIG_PATH = REPO_ROOT / "config" / "llm.yaml"

# Names the user can put in LLM_PROVIDER / config/llm.yaml.
PROVIDER_ALIASES = {
    "litellm": "litellm",
    "lite": "litellm",
    "proxy": "litellm",
    "x": "xai",
    "xai": "xai",
    "grok": "xai",
    "spacexai": "xai",
    "spacexsi": "xai",
    "openai": "openai",
    "ollama": "ollama",
    "custom": "custom",
}

PROVIDERS = {
    "litellm": {
        "base_url": "http://127.0.0.1:4000/v1",
        "key_env": "LITELLM_API_KEY",
        "style": "chat",
        "default_model": "qwen3.8-flash",
    },
    "xai": {
        "base_url": "https://api.x.ai/v1",
        "key_env": "XAI_API_KEY",
        "style": "responses",
        "default_model": "grok-4.7",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "key_env": "OPENAI_API_KEY",
        "style": "chat",
        "default_model": "gpt-4.1-mini",
    },
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "key_env": None,
        "style": "chat",
        "default_model": "llama3.2",
    },
    "custom": {
        "base_url": "http://127.0.0.1:11434/v1",
        "key_env": "LLM_API_KEY",
        "style": "chat",
        "default_model": "",
    },
}


class LlmConfigError(ValueError):
    """Provider, model or key badly configured."""


class LlmCallError(LlmConfigError):
    """A call that reached (or tried to reach) the model and failed.

    `kind` drives the retry queue and the metrics:
    rate_limit | timeout | connection | slot_wait | http_5xx | http |
    empty | length (output cut by max_tokens).
    `retry_after` is the server's Retry-After in seconds, when it sent one.
    Subclass of LlmConfigError so existing `except LlmConfigError` keeps working.
    """

    def __init__(self, message: str, *, kind: str, retry_after: Optional[float] = None,
                 status: Optional[int] = None):
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after
        self.status = status


# Process counters, read by the enrich summary (`stats_snapshot`).
_STATS: Counter = Counter()
_STATS_LOCK = threading.Lock()


def _count(key: str, n: int = 1) -> None:
    with _STATS_LOCK:
        _STATS[key] += n


def stats_snapshot() -> dict:
    with _STATS_LOCK:
        return dict(_STATS)


def reset_stats() -> None:
    with _STATS_LOCK:
        _STATS.clear()


def error_kind(exc: BaseException) -> str:
    """Retry-queue category of any exception a completer can raise."""
    kind = getattr(exc, "kind", None)
    if isinstance(kind, str) and kind:
        return kind
    if isinstance(exc, (requests.Timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, requests.ConnectionError):
        return "connection"
    if isinstance(exc, ValueError):  # json.JSONDecodeError and friends
        return "invalid_json"
    return "other"


def parse_retry_after(value: Any, now: Optional[datetime] = None) -> Optional[float]:
    """Retry-After as seconds: delta-seconds or an HTTP date. None when unusable."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = float(text)
        return seconds if seconds >= 0 else None
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    delta = (when - (now or datetime.now(timezone.utc))).total_seconds()
    return max(0.0, delta)


def _thinking_disabled(cfg: "LlmConfig") -> bool:
    """Qwen3 on NaN thinks by default. Measured on 18-nov-2026 from the worker
    (qwen3.8-flash, tone prompt of 10 headlines, max_tokens 800): 800/800
    reasoning_tokens, content "", finish_reason "length"; with 4000 it still
    spent all 4000 on reasoning (61 s). With enable_thinking=false: 527 tokens,
    finish_reason "stop", 5 s. On by default only for the LiteLLM proxy:
    the real OpenAI API rejects unknown body fields.
    """
    raw = (os.environ.get("LLM_DISABLE_THINKING") or "").strip().lower()
    if raw:
        return raw in ("1", "true", "yes", "on")
    return cfg.provider in {"litellm", "custom", "ollama"}


@dataclass(frozen=True)
class LlmConfig:
    provider: str
    model: str
    base_url: str
    api_key: Optional[str]
    style: str
    timeout_seconds: float


def load_llm_config(
    provider: Optional[str] = None,
    model: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    yaml_path: Optional[Path] = None,
) -> LlmConfig:
    """Env beats YAML. Explicit `provider`/`model` beat both."""
    environ = env if env is not None else os.environ
    file_cfg = _read_yaml(yaml_path or CONFIG_PATH)

    raw_provider = (
        provider
        or environ.get("LLM_PROVIDER")
        or file_cfg.get("provider")
        or "litellm"
    )
    resolved = PROVIDER_ALIASES.get(str(raw_provider).strip().lower())
    if not resolved:
        known = ", ".join(sorted(PROVIDER_ALIASES))
        raise LlmConfigError(f"Unknown LLM provider: {raw_provider!r}. Use one of: {known}")

    spec = PROVIDERS[resolved]
    timeout = float(environ.get("LLM_TIMEOUT_SECONDS") or file_cfg.get("timeout_seconds") or 60)
    base_url = (environ.get("LLM_BASE_URL") or spec["base_url"]).rstrip("/")
    style = (environ.get("LLM_API_STYLE") or spec["style"]).strip().lower()
    model_name = (
        model
        or environ.get("LLM_MODEL")
        or file_cfg.get("model")
        or spec["default_model"]
    )
    if not model_name:
        raise LlmConfigError("LLM_MODEL (o config/llm.yaml model) es obligatorio.")

    key_env = spec["key_env"]
    api_key = None
    if key_env:
        api_key = (environ.get(key_env) or environ.get("LLM_API_KEY") or "").strip() or None
        if not api_key:
            raise LlmConfigError(f"Missing API key ({key_env} or LLM_API_KEY).")

    return LlmConfig(
        provider=resolved,
        model=str(model_name).strip(),
        base_url=base_url,
        api_key=api_key,
        style=style,
        timeout_seconds=timeout,
    )


def _timeout(cfg: "LlmConfig") -> tuple[float, float]:
    """(connect, read). Un host inalcanzable debe fallar en segundos, no en 60 s.

    Medido en prod: el gateway puede apuntar a una IP de la LAN de desarrollo,
    inalcanzable desde el servidor público. Con un unico timeout de 60 s,
    cada llamada esperaba el minuto completo antes de fallar y el enrich gastaba
    dos timeouts por ciclo sin producir nada.
    """
    connect = float(os.environ.get("LLM_CONNECT_TIMEOUT") or 5)
    return (connect, float(cfg.timeout_seconds))


def complete(
    prompt: str,
    *,
    system: Optional[str] = None,
    config: Optional[LlmConfig] = None,
    session: Optional[requests.Session] = None,
) -> str:
    """A single text completion. `session` injectable for tests."""
    cfg = config or load_llm_config()
    messages: list[dict[str, str]] = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    return complete_messages(messages, config=cfg, session=session)


def complete_messages(
    messages: list[dict[str, str]],
    *,
    config: Optional[LlmConfig] = None,
    session: Optional[requests.Session] = None,
) -> str:
    cfg = config or load_llm_config()
    http = session or requests
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    # Bounded output: an unbounded generation is what makes the gateway hit the
    # read timeout on long rerank/tone prompts. A tone batch of 10 headlines
    # needs ~550 tokens without thinking; 1200 leaves room for long brand names.
    max_tokens = int(os.environ.get("LLM_MAX_TOKENS") or 1200)

    if cfg.style == "responses":
        url = f"{cfg.base_url}/responses"
        payload: dict[str, Any] = {
            "model": cfg.model,
            "input": messages,
            "store": False,
            "max_output_tokens": max_tokens,
        }
    elif cfg.style == "chat":
        url = f"{cfg.base_url}/chat/completions"
        payload = {"model": cfg.model, "messages": messages, "max_tokens": max_tokens}
        if _thinking_disabled(cfg):
            payload["chat_template_kwargs"] = {"enable_thinking": False}
    else:
        raise LlmConfigError(f"LLM_API_STYLE no soportado: {cfg.style!r} (responses|chat)")

    from core import llm_limiter

    # A truncated JSON answer cannot be repaired by the persistent queue: it
    # would send the exact same request six times. Expand once here, then let
    # the caller use its heuristic if the larger response is still truncated.
    for attempt in range(2):
        if cfg.style == "responses":
            payload["max_output_tokens"] = max_tokens
        else:
            payload["max_tokens"] = max_tokens
        _count("calls")
        try:
            with llm_limiter.slot():
                response = http.post(url, json=payload, headers=headers, timeout=_timeout(cfg))
                text = _read_response(response, cfg.style)
        except llm_limiter.SlotTimeout as exc:
            raise _failed(LlmCallError(str(exc), kind="slot_wait")) from exc
        except requests.Timeout as exc:
            raise _failed(LlmCallError(f"LLM timeout: {exc}", kind="timeout")) from exc
        except requests.ConnectionError as exc:
            raise _failed(LlmCallError(f"LLM connection error: {exc}", kind="connection")) from exc
        except LlmCallError as exc:
            if exc.kind == "length" and attempt == 0:
                # Only worth retrying when the ceiling actually grows: at 4000
                # doubling clamps to the same value and the retry would resend
                # the identical request. Go straight to the caller's fallback.
                expanded = min(4000, max_tokens * 2)
                if expanded > max_tokens:
                    _count("length_expanded_retry")
                    max_tokens = expanded
                    continue
            raise _failed(exc)
        _count("ok")
        return text
    raise AssertionError("unreachable")


def _failed(exc: LlmCallError) -> LlmCallError:
    _count("fail." + exc.kind)
    return exc


def _read_response(response, style: str) -> str:
    status = int(getattr(response, "status_code", 200) or 200)
    if status >= 400:
        body = (getattr(response, "text", "") or "")[:500]
        lowered = body.lower()
        headers = getattr(response, "headers", None) or {}
        retry_after = parse_retry_after(headers.get("retry-after") or headers.get("Retry-After"))
        if status == 429 or "rate limit" in lowered or "concurrency limit" in lowered:
            kind = "rate_limit"
        elif status >= 500:
            kind = "http_5xx"
        else:
            kind = "http"
        raise LlmCallError(f"LLM HTTP {status}: {body}", kind=kind,
                           retry_after=retry_after, status=status)

    data = response.json()
    text = _extract_text(data, style)
    finish = _finish_reason(data, style)
    if finish == "length":
        usage = data.get("usage") or {}
        reasoning = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens")
        raise LlmCallError(
            "The LLM output was cut by max_tokens (finish_reason=length, "
            f"content_chars={len(text)}, reasoning_tokens={reasoning}).",
            kind="length",
        )
    if not text:
        raise LlmCallError("The LLM returned an empty response.", kind="empty")
    return text


def _finish_reason(data: Mapping[str, Any], style: str) -> Optional[str]:
    if style == "responses":
        if data.get("status") == "incomplete":
            reason = (data.get("incomplete_details") or {}).get("reason")
            return "length" if reason == "max_output_tokens" else reason
        return None
    choices = data.get("choices") or []
    if choices and isinstance(choices[0], Mapping):
        return choices[0].get("finish_reason")
    return None


def _extract_text(data: Mapping[str, Any], style: str) -> str:
    if style == "responses":
        direct = data.get("output_text")
        if isinstance(direct, str) and direct.strip():
            return direct.strip()
        chunks: list[str] = []
        for item in data.get("output") or []:
            if not isinstance(item, Mapping):
                continue
            for part in item.get("content") or []:
                if isinstance(part, Mapping) and part.get("type") in ("output_text", "text"):
                    value = part.get("text") or ""
                    if value:
                        chunks.append(str(value))
        return "".join(chunks).strip()

    choices = data.get("choices") or []
    if choices:
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        return str(content).strip()
    return ""


def _read_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return loaded if isinstance(loaded, dict) else {}


def list_models(
    *,
    config: Optional[LlmConfig] = None,
    session: Optional[requests.Session] = None,
) -> list[str]:
    """GET /models of the proxy. Useful to see the ids LiteLLM exposes."""
    cfg = config or load_llm_config()
    http = session or requests
    headers = {}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    response = http.get(f"{cfg.base_url}/models", headers=headers, timeout=_timeout(cfg))
    response.raise_for_status()
    data = response.json()
    return [item.get("id") for item in data.get("data") or [] if item.get("id")]


def _smoke() -> int:
    """Live smoke: lists models and a minimal completion. Does not print the API key."""
    cfg = load_llm_config()
    print(f"provider={cfg.provider} model={cfg.model} base_url={cfg.base_url}")
    try:
        models = list_models(config=cfg)
        print("models=" + ",".join(models[:20]))
        if models and cfg.model not in models:
            print(f"warning: {cfg.model!r} is not in /models; the proxy may alias it anyway.")
    except Exception as exc:
        print(f"warning: could not list /models ({exc})")
    text = complete("Reply with exactly OK.", system="You are a ping probe. No extra text.")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(_smoke())
