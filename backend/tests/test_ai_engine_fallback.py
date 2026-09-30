"""
Unit tests for AIEngine.complete()'s provider-fallback logic
(app/services/ai_engine.py).

Added after real-world testing (a live `docker compose up` run against the
free Gemini tier) showed AI_FALLBACK_PROVIDER only ever triggered on an
immediate 429 (quota/rate-limit) error, never on a transient failure (a
503 "model is currently experiencing high demand", or a timeout) that had
already burned through `_dispatch`'s own 3 retries. In practice that meant
a demand spike on the primary provider could take upwards of a minute to
finally surface as an error - blowing past NFR-01's <=5s response-time
target - even with a perfectly healthy, configured fallback provider
sitting unused the whole time. See the `complete()` docstring/comments in
ai_engine.py for the fix.

These tests monkeypatch `AIEngine._dispatch` directly (replacing the whole
method, tenacity retry decorator included) so they exercise exactly the
branching logic in `complete()` itself, with no real network calls, no
retry backoff sleeps, and no dependency on any API key actually working.
"""
from __future__ import annotations

import pytest

from app.core.config import Settings
from app.services.ai_engine import (
    AICompletion,
    AIEngine,
    AIEngineError,
    AIRateLimitOrQuotaError,
)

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


async def test_falls_back_on_exhausted_transient_error(monkeypatch):
    """The fix under test: a non-quota AIEngineError (standing in for a 503
    that already used up _dispatch's own retries) must now trigger
    fallback, not just a 429."""
    engine = _engine()
    calls: list[str] = []

    async def fake_dispatch(self, provider_name, system_prompt, user_prompt, max_tokens):
        calls.append(provider_name)
        if provider_name == "gemini":
            raise AIEngineError("gemini API call failed: Error code 503 - high demand")
        return AICompletion(text="fallback worked", provider=provider_name, model="m")

    monkeypatch.setattr(AIEngine, "_dispatch", fake_dispatch)

    result = await engine.complete("sys", "user")

    assert result.provider == "groq"
    assert result.text == "fallback worked"
    assert calls == ["gemini", "groq"]


async def test_falls_back_on_quota_error_unchanged(monkeypatch):
    """Regression: the original 429-triggers-fallback path must still work
    exactly as before."""
    engine = _engine()
    calls: list[str] = []

    async def fake_dispatch(self, provider_name, system_prompt, user_prompt, max_tokens):
        calls.append(provider_name)
        if provider_name == "gemini":
            raise AIRateLimitOrQuotaError("gemini rejected the request with HTTP 429")
        return AICompletion(text="fallback worked", provider=provider_name, model="m")

    monkeypatch.setattr(AIEngine, "_dispatch", fake_dispatch)

    result = await engine.complete("sys", "user")

    assert result.provider == "groq"
    assert calls == ["gemini", "groq"]


async def test_primary_success_never_touches_fallback(monkeypatch):
    engine = _engine()
    calls: list[str] = []

    async def fake_dispatch(self, provider_name, system_prompt, user_prompt, max_tokens):
        calls.append(provider_name)
        return AICompletion(text="primary worked", provider=provider_name, model="m")

    monkeypatch.setattr(AIEngine, "_dispatch", fake_dispatch)

    result = await engine.complete("sys", "user")

    assert result.provider == "gemini"
    assert calls == ["gemini"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"AI_FALLBACK_PROVIDER": "none"},
        {"GROQ_API_KEY": None},
        {"AI_PROVIDER": "groq", "AI_FALLBACK_PROVIDER": "groq"},
    ],
    ids=["fallback_disabled", "fallback_key_missing", "fallback_equals_primary"],
)
async def test_no_fallback_when_not_actually_available(monkeypatch, overrides):
    """No fallback provider configured, no key for it, or it's the same as
    the primary - in all three cases the original error must propagate
    instead of silently swallowing it or looping."""
    engine = _engine(**overrides)

    async def fake_dispatch(self, provider_name, system_prompt, user_prompt, max_tokens):
        raise AIEngineError(f"{provider_name} API call failed: Error code 503 - high demand")

    monkeypatch.setattr(AIEngine, "_dispatch", fake_dispatch)

    with pytest.raises(AIEngineError):
        await engine.complete("sys", "user")
