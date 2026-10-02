"""
Regression test for a real crash hit via the live app (`docker compose up`,
analyzing CVE-2024-1234 against a busy Gemini free-tier endpoint):

    tenacity.RetryError: RetryError[<Future ... raised AIEngineError>]

`AIEngine._dispatch` is decorated with `@retry(stop=stop_after_attempt(2),
...)`. Without `reraise=True`, tenacity's default behavior when retries are
exhausted is to raise its OWN `tenacity.RetryError` wrapping the last
exception, rather than re-raising that exception itself. `complete()`
catches `except AIEngineError` to decide whether to fall back to
AI_FALLBACK_PROVIDER - a bare `tenacity.RetryError` does not match that
`except` clause, so it skipped the fallback logic entirely and propagated
all the way up to the FastAPI generic-exception handler, surfacing to the
user as HTTP 500 "An unexpected error occurred" instead of either a
successful fallback or a clean HTTP 503.

The existing tests in test_ai_engine_fallback.py monkeypatch
`AIEngine._dispatch` directly, which replaces the `@retry`-decorated method
wholesale and so never exercises the decorator itself - that's why this bug
shipped despite that file's (otherwise relevant) fallback coverage. These
tests instead monkeypatch one level deeper
(`_complete_openai_compatible`), so the real tenacity decorator on
`_dispatch` runs for real and actually exhausts its retries.
"""
from __future__ import annotations

import pytest
import tenacity

from app.core.config import Settings
from app.services.ai_engine import AICompletion, AIEngine, AIEngineError

pytestmark = pytest.mark.asyncio


def _engine(**settings_overrides) -> AIEngine:
    base = dict(
        JWT_SECRET_KEY="test-secret",
        AI_PROVIDER="gemini",
        GEMINI_API_KEY="gemini-test-key",
        GROQ_API_KEY="groq-test-key",
        AI_FALLBACK_PROVIDER="groq",
    )
    base.update(settings_overrides)
    engine = AIEngine()
    engine.settings = Settings(**base)
    return engine


async def test_exhausted_retries_surface_as_ai_engine_error_not_retry_error(monkeypatch):
    """The core bug: with the real @retry decorator exercised (both of its
    2 attempts failing), the exception that escapes _dispatch() must be
    the original AIEngineError, never tenacity.RetryError."""
    engine = _engine(AI_FALLBACK_PROVIDER="none")  # isolate _dispatch itself, not complete()'s fallback
    calls: list[str] = []

    async def fake_openai_compatible(self, *args, **kwargs):
        calls.append("attempt")
        raise AIEngineError("gemini API call failed: Error code 503 - high demand")

    monkeypatch.setattr(AIEngine, "_complete_openai_compatible", fake_openai_compatible)

    with pytest.raises(AIEngineError) as exc_info:
        await engine._dispatch("gemini", "sys", "user", 300)

    assert not isinstance(exc_info.value, tenacity.RetryError)
    assert len(calls) == 2  # stop_after_attempt(2): confirms retries actually ran


async def test_real_retry_exhaustion_still_triggers_fallback(monkeypatch):
    """End-to-end version of the bug as the user hit it live: a transient
    failure that survives both of _dispatch's real attempts (decorator not
    mocked out) must still fail over to AI_FALLBACK_PROVIDER via
    complete(), instead of surfacing as an unhandled 500."""
    engine = _engine()
    calls: list[str] = []

    async def fake_openai_compatible(self, system_prompt, user_prompt, max_tokens, *, provider_name, **kwargs):
        calls.append(provider_name)
        if provider_name == "gemini":
            raise AIEngineError("gemini API call failed: Error code 503 - high demand")
        return AICompletion(text="fallback worked", provider=provider_name, model="m")

    monkeypatch.setattr(AIEngine, "_complete_openai_compatible", fake_openai_compatible)

    result = await engine.complete("sys", "user")

    assert result.provider == "groq"
    assert result.text == "fallback worked"
    # 2 real gemini attempts (stop_after_attempt(2)) then 1 groq attempt
    assert calls == ["gemini", "gemini", "groq"]
