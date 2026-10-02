"""
Core AI Engine (Layer 3).

Wraps the OpenAI GPT API and the Anthropic Claude API behind one interface,
selected at runtime via AI_PROVIDER (report section 3.11: "OpenAI GPT-4
API / Anthropic Claude API: LLM backbone for interpretation generation").
Temperature is fixed at 0.2 per report section 3.14 ("Temperature is set
to 0.2 to maximize determinism and minimize hallucination risk").

Two additional providers, "gemini" (Google Gemini) and "groq", are
supported as free-tier, no-credit-card alternatives to the two providers
named in the report. Both expose an OpenAI-compatible
`/chat/completions` endpoint, so they are implemented by pointing the
same `openai` SDK client at a different `base_url` instead of adding new
dependencies (see `_complete_openai_compatible`).

This module performs REAL network calls to the configured provider - it
raises AIEngineError (surfaced to the client as HTTP 502/503) if no API
key is configured or the provider call fails, rather than fabricating a
response.
"""
from __future__ import annotations

from dataclasses import dataclass

from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from app.core.config import get_settings
from app.core.logging_config import get_logger

logger = get_logger(__name__)


class AIEngineError(Exception):
    pass


class AIProviderNotConfiguredError(AIEngineError):
    pass


class AIRateLimitOrQuotaError(AIEngineError):
    """The provider rejected the call with HTTP 429. This covers two very
    different situations Gemini/Groq/OpenAI all report the same way: a
    short-lived per-minute rate limit (worth retrying) and a free-tier
    per-day quota being exhausted (retrying does nothing until the quota
    resets, and free-tier daily quotas can be as low as ~20 requests/day
    for some Gemini models) - so this is deliberately NOT retried
    automatically; see `_is_retryable` below."""


def _is_retryable(exc: BaseException) -> bool:
    # Retry transient failures (network hiccups, "model is currently
    # experiencing high demand" 503s) but never a 429: bombarding a
    # rate/quota-limited endpoint with retries just burns through an
    # already-scarce free-tier daily quota for no benefit.
    return isinstance(exc, AIEngineError) and not isinstance(exc, AIRateLimitOrQuotaError)


@dataclass
class AICompletion:
    text: str
    provider: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


class AIEngine:
    def __init__(self) -> None:
        self.settings = get_settings()

    @property
    def provider(self) -> str:
        return self.settings.AI_PROVIDER

    @property
    def model(self) -> str:
        if self.provider == "openai":
            return self.settings.OPENAI_MODEL
        if self.provider == "gemini":
            return self.settings.GEMINI_MODEL
        if self.provider == "groq":
            return self.settings.GROQ_MODEL
        return self.settings.ANTHROPIC_MODEL

    def _provider_api_key(self, provider_name: str) -> str | None:
        return {
            "openai": self.settings.OPENAI_API_KEY,
            "anthropic": self.settings.ANTHROPIC_API_KEY,
            "gemini": self.settings.GEMINI_API_KEY,
            "groq": self.settings.GROQ_API_KEY,
        }.get(provider_name)

    async def complete(self, system_prompt: str, user_prompt: str, max_tokens: int = 700) -> AICompletion:
        try:
            return await self._dispatch(self.provider, system_prompt, user_prompt, max_tokens)
        except AIEngineError as exc:
            # Falls back for BOTH failure shapes: an immediate 429 (quota/
            # rate-limit - AIRateLimitOrQuotaError, never retried, see
            # _is_retryable) and a transient failure (503 "high demand",
            # timeout, etc.) that has already exhausted _dispatch's own 3
            # retries below. Originally this only covered the 429 case,
            # which meant a demand spike on the primary provider fell
            # through 3 backed-off retries (up to ~10s each) and only THEN
            # surfaced as an error to the caller, with no fallback -
            # sometimes taking over a minute end to end and blowing past
            # NFR-01's <=5s target even though a working free-tier fallback
            # provider was configured and sitting unused the whole time.
            fallback = self.settings.AI_FALLBACK_PROVIDER
            # Only fall back when it's actually a *different*, configured
            # provider - otherwise there's nothing useful to fall back to,
            # so the original error is re-raised as-is.
            if fallback in (None, "none", self.provider) or not self._provider_api_key(fallback):
                raise
            logger.warning(
                "ai_provider_fallback",
                primary=self.provider,
                fallback=fallback,
                reason=str(exc),
            )
            return await self._dispatch(fallback, system_prompt, user_prompt, max_tokens)

    # Retries only 503-style transient failures ("model is currently
    # experiencing high demand"), never a 429 (see AIRateLimitOrQuotaError
    # and _is_retryable above) - a 429 instead goes straight to the
    # AI_FALLBACK_PROVIDER logic in complete() above.
    #
    # 2 attempts (1 retry), backoff capped at 4s: this used to be 3
    # attempts / up to 10s backoff, which - live-tested against a real
    # Gemini demand spike - combined with the old 45s per-attempt timeout
    # into requests that took 75s+ and still hadn't fallen over to
    # AI_FALLBACK_PROVIDER. A demand spike that's going to clear in the
    # next second or two is worth one quick retry for; a provider that's
    # still failing after that is better served by falling over to a
    # different provider (complete() above) than by this function trying
    # the same one a third time. See the AI_REQUEST_TIMEOUT_SECONDS
    # comment in config.py for the other half of this budget, and
    # tests/test_ai_engine_fallback.py for regression coverage of the
    # fallback path this feeds into.
    # reraise=True is load-bearing: without it, tenacity's default behavior
    # on exhausting stop_after_attempt(2) is to raise its OWN
    # tenacity.RetryError wrapping the last AIEngineError, instead of
    # re-raising that AIEngineError itself. complete()'s `except
    # AIEngineError` above does not match a RetryError, so the fallback
    # logic it guards never ran for this path - a transient failure that
    # survived both attempts fell straight through to the generic 500
    # handler in main.py instead of failing over to AI_FALLBACK_PROVIDER
    # (confirmed live: CVE-2024-1234 against a busy Gemini endpoint,
    # backend log showed `tenacity.RetryError: RetryError[<Future ...
    # raised AIEngineError>]`). The existing fallback tests in
    # tests/test_ai_engine_fallback.py didn't catch this because they
    # monkeypatch _dispatch itself, bypassing this decorator entirely; see
    # tests/test_ai_engine_retry_reraise.py for a regression test that
    # exercises the real decorator.
    @retry(
        stop=stop_after_attempt(2),
        wait=wait_exponential(multiplier=1, min=1, max=4),
        retry=retry_if_exception(_is_retryable),
        reraise=True,
    )
    async def _dispatch(
        self, provider_name: str, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> AICompletion:
        if provider_name == "openai":
            return await self._complete_openai(system_prompt, user_prompt, max_tokens)
        if provider_name == "anthropic":
            return await self._complete_anthropic(system_prompt, user_prompt, max_tokens)
        if provider_name == "gemini":
            return await self._complete_openai_compatible(
                system_prompt,
                user_prompt,
                max_tokens,
                provider_name="gemini",
                api_key=self.settings.GEMINI_API_KEY,
                base_url=self.settings.GEMINI_BASE_URL,
                model=self.settings.GEMINI_MODEL,
                missing_key_message=(
                    "GEMINI_API_KEY is not configured. Get a free key at "
                    "https://aistudio.google.com/apikey and set it in the environment (.env) to "
                    "enable AI interpretation."
                ),
            )
        if provider_name == "groq":
            return await self._complete_openai_compatible(
                system_prompt,
                user_prompt,
                max_tokens,
                provider_name="groq",
                api_key=self.settings.GROQ_API_KEY,
                base_url=self.settings.GROQ_BASE_URL,
                model=self.settings.GROQ_MODEL,
                missing_key_message=(
                    "GROQ_API_KEY is not configured. Get a free key at "
                    "https://console.groq.com/keys and set it in the environment (.env) to "
                    "enable AI interpretation."
                ),
            )
        raise AIEngineError(f"Unsupported AI_PROVIDER: {provider_name}")

    async def _complete_openai(self, system_prompt: str, user_prompt: str, max_tokens: int) -> AICompletion:
        if not self.settings.OPENAI_API_KEY:
            raise AIProviderNotConfiguredError(
                "OPENAI_API_KEY is not configured. Set it in the environment (.env) to enable "
                "AI interpretation."
            )
        return await self._complete_openai_compatible(
            system_prompt,
            user_prompt,
            max_tokens,
            provider_name="openai",
            api_key=self.settings.OPENAI_API_KEY,
            base_url=None,
            model=self.settings.OPENAI_MODEL,
            missing_key_message="OPENAI_API_KEY is not configured.",
        )

    async def _complete_openai_compatible(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        *,
        provider_name: str,
        api_key: str | None,
        base_url: str | None,
        model: str,
        missing_key_message: str,
    ) -> AICompletion:
        """Shared implementation for every provider that exposes an
        OpenAI-compatible `/chat/completions` endpoint: OpenAI itself
        (base_url=None -> SDK default), Google Gemini, and Groq. Gemini and
        Groq are free-tier providers with no credit card required, added as
        alternatives to the two providers named in the report (section
        3.11)."""
        if not api_key:
            raise AIProviderNotConfiguredError(missing_key_message)
        try:
            from openai import AsyncOpenAI, RateLimitError
        except ImportError as exc:  # pragma: no cover
            raise AIEngineError("openai package is not installed") from exc

        # max_retries=0: the `openai` SDK retries transient errors (like a
        # 503) internally by default *in addition to* the tenacity retry on
        # `_dispatch` below, so a single logical "attempt" from our
        # perspective could silently become several real HTTP attempts with
        # their own backoff stacked underneath ours - this is what turned
        # one demand-spike into the ~75-second request seen in testing.
        # Retries are handled in exactly one place (the `@retry` on
        # `_dispatch`) so the real attempt count and total wait stay
        # predictable and `complete()`'s fallback logic above triggers
        # promptly instead of after two layers of backoff.
        client_kwargs = {
            "api_key": api_key,
            "timeout": self.settings.AI_REQUEST_TIMEOUT_SECONDS,
            "max_retries": 0,
        }
        if base_url:
            client_kwargs["base_url"] = base_url
        client = AsyncOpenAI(**client_kwargs)
        try:
            response = await client.chat.completions.create(
                model=model,
                temperature=self.settings.AI_TEMPERATURE,
                max_tokens=max_tokens,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )
        except RateLimitError as exc:
            logger.error(f"{provider_name}_rate_limit_or_quota", error=str(exc))
            raise AIRateLimitOrQuotaError(
                f"{provider_name} rejected the request with HTTP 429 (rate limit or free-tier daily "
                f"quota exceeded for model '{model}'). This is not a bug: free-tier daily quotas for "
                f"some models can be as low as ~20 requests/day. Wait for the quota to reset, or "
                f"switch AI_PROVIDER/GEMINI_MODEL (or GROQ_MODEL) in .env to a provider/model with "
                f"more free-tier headroom. Original error: {exc}"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            logger.error(f"{provider_name}_call_failed", error=str(exc))
            raise AIEngineError(f"{provider_name} API call failed: {exc}") from exc

        choice = response.choices[0]
        usage = response.usage
        return AICompletion(
            text=(choice.message.content or "").strip(),
            provider=provider_name,
            model=model,
            prompt_tokens=getattr(usage, "prompt_tokens", None),
            completion_tokens=getattr(usage, "completion_tokens", None),
        )

    async def _complete_anthropic(self, system_prompt: str, user_prompt: str, max_tokens: int) -> AICompletion:
        if not self.settings.ANTHROPIC_API_KEY:
            raise AIProviderNotConfiguredError(
                "ANTHROPIC_API_KEY is not configured. Set it in the environment (.env) to enable "
                "AI interpretation."
            )
        try:
            from anthropic import AsyncAnthropic
        except ImportError as exc:  # pragma: no cover
            raise AIEngineError("anthropic package is not installed") from exc

        client = AsyncAnthropic(
            api_key=self.settings.ANTHROPIC_API_KEY,
            timeout=self.settings.AI_REQUEST_TIMEOUT_SECONDS,
            max_retries=0,  # see the matching comment in _complete_openai_compatible above
        )
        try:
            response = await client.messages.create(
                model=self.settings.ANTHROPIC_MODEL,
                max_tokens=max_tokens,
                temperature=self.settings.AI_TEMPERATURE,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("anthropic_call_failed", error=str(exc))
            raise AIEngineError(f"Anthropic API call failed: {exc}") from exc

        text_parts = [block.text for block in response.content if getattr(block, "type", "") == "text"]
        return AICompletion(
            text="".join(text_parts).strip(),
            provider="anthropic",
            model=self.settings.ANTHROPIC_MODEL,
            prompt_tokens=getattr(response.usage, "input_tokens", None),
            completion_tokens=getattr(response.usage, "output_tokens", None),
        )


_engine_singleton: AIEngine | None = None


def get_ai_engine() -> AIEngine:
    global _engine_singleton
    if _engine_singleton is None:
        _engine_singleton = AIEngine()
    return _engine_singleton
