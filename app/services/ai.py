
import os
import logging
import time

from urllib.parse import urlparse

from openai import OpenAI
from dotenv import load_dotenv


# =================================
# Load Environment Variables
# =================================
load_dotenv()

logger = logging.getLogger(__name__)


def get_required_env(name):

    value = os.getenv(name)

    if not value or not value.strip():
        raise ValueError(
            f"Environment variable {name} is not configured"
        )

    return value.strip()


# =================================
# Truncation sentinel
# =================================
class TruncatedResponseError(RuntimeError):
    """Raised when the model stopped because it hit the max_tokens limit.

    A truncated JSON body is almost always unparseable, so we surface this
    as a distinct error (instead of silently returning the partial text)
    so the caller can react: split the batch, or retry with a fallback
    model when one is configured.
    """


# =================================
# AI Service
# =================================
class AIService:

    def __init__(self):

        self.base_url = get_required_env("AVALAI_BASE_URL")
        self.api_key = get_required_env("AVALAI_API_KEY")
        self.model = get_required_env("AVALAI_MODEL")

        self.temperature = float(
            get_required_env("AVALAI_TEMPERATURE")
        )

        self.timeout = int(
            os.getenv("AVALAI_TIMEOUT", "180").strip()
        )
        self.max_retries = int(
            os.getenv("AVALAI_MAX_RETRIES", "1").strip()
        )

        # Max output tokens. Many OpenAI-compatible gateways default to
        # 4096 tokens even when the underlying model supports much more,
        # which silently truncates long structured JSON responses and
        # breaks downstream validation. Set this explicitly to a generous
        # value. Use AVALAI_MAX_TOKENS=0 (or empty) to leave it unset and
        # preserve the previous behavior.
        try:
            self.max_tokens = int(
                os.getenv("AVALAI_MAX_TOKENS", "8000").strip()
            )
        except ValueError:
            self.max_tokens = 8000
        if self.max_tokens < 0:
            raise ValueError(
                "AVALAI_MAX_TOKENS must be >= 0 (0 = do not set)"
            )

        # Optional JSON mode. When the backend supports
        # response_format={"type": "json_object"} it forces valid JSON
        # output and eliminates prose-wrapped / malformed responses.
        # Disabled by default for safety; enable with AVALAI_JSON_MODE=true
        # if your provider supports it.
        self.json_mode = (
            os.getenv("AVALAI_JSON_MODE", "false").strip().lower()
            in ("1", "true", "yes", "on")
        )

        # Optional fallback model. When the primary model fails (timeout,
        # 5xx, provider outage) or returns a truncated response, the same
        # request is retried once with this model. Choose a model on a
        # DIFFERENT provider backend than the primary so an outage of one
        # provider does not take down the whole assessment. Leave empty to
        # disable fallback (previous behaviour).
        self.fallback_model = (
            os.getenv("AVALAI_FALLBACK_MODEL", "").strip() or None
        )

        self.system_prompt = get_required_env(
            "AVALAI_SYSTEM_PROMPT"
        )

        # Validate API URL
        parsed_url = urlparse(self.base_url)

        if (
            parsed_url.scheme not in ("http", "https")
            or not parsed_url.hostname
        ):
            raise ValueError("Invalid AVALAI_BASE_URL")

        # Validate temperature
        if not 0 <= self.temperature <= 2:
            raise ValueError(
                "AVALAI_TEMPERATURE must be between 0 and 2"
            )

        # Validate timeout
        if self.timeout <= 0:
            raise ValueError(
                "AVALAI_TIMEOUT must be greater than zero"
            )

        if self.max_retries < 0 or self.max_retries > 5:
            raise ValueError(
                "AVALAI_MAX_RETRIES must be between 0 and 5"
            )

        # Initialize OpenAI-compatible client. Keep retries limited because
        # a timeout on a large prompt should not trigger several long waits.
        self.client = OpenAI(
            api_key=self.api_key,
            base_url=self.base_url,
            timeout=self.timeout,
            max_retries=self.max_retries
        )

    # =================================
    # AI Analysis
    # =================================
    def analyze(self, prompt: str) -> str:

        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("AI prompt cannot be empty")

        started_at = time.monotonic()
        prompt_chars = len(prompt)

        logger.info(
            "AvalAI request started: model=%s prompt_chars=%s timeout=%ss "
            "retries=%s fallback=%s",
            self.model,
            prompt_chars,
            self.timeout,
            self.max_retries,
            self.fallback_model or "none"
        )

        content, finish_reason, used_model = self._complete_with_fallback(
            system_prompt=self.system_prompt,
            user_prompt=prompt,
            temperature=self.temperature,
            prompt_chars=prompt_chars,
            started_at=started_at,
        )

        # If we still got a truncated response after any fallback attempt,
        # log it so the root cause stays visible in the run output.
        if finish_reason == "length":
            logger.warning(
                "AvalAI response truncated (finish_reason=length): "
                "model=%s max_tokens=%s prompt_chars=%s. Consider reducing "
                "AI_ANALYSIS_BATCH_SIZE.",
                used_model,
                self.max_tokens,
                prompt_chars
            )

        if not content:
            raise RuntimeError(
                "AI service returned an empty response"
            )

        return content

    # =================================
    # Model call helpers (with fallback)
    # =================================
    def _complete(self, model, system_prompt, user_prompt, temperature):
        """Perform one chat-completion call against ``model``.

        Returns ``(content, finish_reason)``. Raises on transport / HTTP
        errors so the caller can decide to fall back to another model.
        """
        create_kwargs = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
        }
        if self.max_tokens > 0:
            create_kwargs["max_tokens"] = self.max_tokens
        if self.json_mode:
            create_kwargs["response_format"] = {
                "type": "json_object"
            }

        response = self.client.chat.completions.create(**create_kwargs)

        if not response.choices:
            raise RuntimeError(
                "AI service returned no response choices"
            )

        finish_reason = None
        try:
            finish_reason = response.choices[0].finish_reason
        except Exception:
            finish_reason = None

        content = response.choices[0].message.content
        if isinstance(content, list):
            content = "".join(
                item.text
                for item in content
                if getattr(item, "text", None)
            )
        if not isinstance(content, str):
            content = ""
        return content.strip(), finish_reason

    def _complete_with_fallback(
        self, system_prompt, user_prompt, temperature,
        prompt_chars, started_at
    ):
        """Call the primary model; on failure OR truncation, retry once
        with the fallback model when one is configured.

        Returns ``(content, finish_reason, used_model)``. Using a fallback
        on a different provider backend survives a full outage of the
        primary provider (e.g. the DeepSeek 522 / read-timeout incident).
        """
        primary_error = None
        primary_content = ""
        primary_finish = None

        try:
            primary_content, primary_finish = self._complete(
                self.model, system_prompt, user_prompt, temperature
            )
        except Exception as error:
            primary_error = error
            elapsed = round(time.monotonic() - started_at, 2)
            logger.warning(
                "AvalAI primary model failed: model=%s prompt_chars=%s "
                "elapsed_seconds=%s error_type=%s",
                self.model,
                prompt_chars,
                elapsed,
                type(error).__name__
            )

        # Primary success: usable, non-truncated content.
        if (
            primary_error is None
            and primary_content
            and primary_finish != "length"
        ):
            elapsed = round(time.monotonic() - started_at, 2)
            logger.info(
                "AvalAI request completed: model=%s prompt_chars=%s "
                "elapsed_seconds=%s",
                self.model,
                prompt_chars,
                elapsed
            )
            return primary_content, primary_finish, self.model

        # No fallback configured: surface the real error, or a distinct
        # truncation error so the caller can react (split the batch).
        if not self.fallback_model:
            if primary_error is not None:
                raise primary_error
            if primary_finish == "length":
                raise TruncatedResponseError(
                    "AI response truncated (finish_reason=length) for "
                    "model=%s prompt_chars=%s. Lower AI_ANALYSIS_BATCH_SIZE "
                    "or set AVALAI_FALLBACK_MODEL."
                    % (self.model, prompt_chars)
                )
            raise RuntimeError(
                "AI service returned an empty response"
            )

        # Fallback path: the primary either errored or was truncated.
        reason = (
            primary_error.__class__.__name__
            if primary_error is not None
            else primary_finish
        )
        logger.info(
            "AvalAI falling back to model=%s prompt_chars=%s reason=%s",
            self.fallback_model,
            prompt_chars,
            reason
        )
        try:
            content, finish_reason = self._complete(
                self.fallback_model, system_prompt, user_prompt, temperature
            )
            elapsed = round(time.monotonic() - started_at, 2)
            logger.info(
                "AvalAI fallback completed: model=%s prompt_chars=%s "
                "elapsed_seconds=%s finish_reason=%s",
                self.fallback_model,
                prompt_chars,
                elapsed,
                finish_reason
            )
            return content, finish_reason, self.fallback_model
        except Exception as error:
            elapsed = round(time.monotonic() - started_at, 2)
            logger.exception(
                "AvalAI fallback also failed: model=%s prompt_chars=%s "
                "elapsed_seconds=%s error_type=%s",
                self.fallback_model,
                prompt_chars,
                elapsed,
                type(error).__name__
            )
            raise

    # =================================
    # BIS Indicator Analysis
    # =================================
    def analyze_bis_indicator(self, prompt: str) -> str:

        """
        Evaluate one BIS security indicator with structured JSON output.

        The BIS engine (app/services/bis) builds the full Persian prompt
        including the indicator description and the evidence bundle. This
        method only performs the model call with deterministic settings:
        low temperature and JSON mode when available, because the caller
        parses the response as a JSON object.
        """

        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("BIS prompt cannot be empty")

        started_at = time.monotonic()
        prompt_chars = len(prompt)
        bis_system_prompt = (
            "شما ارزیاب امنیتی محصولات بانکی هستید. همیشه فقط "
            "یک شیء JSON معتبر و بدون متن اضافه پاسخ دهید."
        )

        content, finish_reason, used_model = self._complete_with_fallback(
            system_prompt=bis_system_prompt,
            user_prompt=prompt,
            temperature=0.1,
            prompt_chars=prompt_chars,
            started_at=started_at,
        )

        if finish_reason == "length":
            logger.warning(
                "BIS indicator response truncated: model=%s "
                "prompt_chars=%s. Indicator falls back to manual "
                "attestation downstream.",
                used_model,
                prompt_chars
            )

        if not content:
            raise RuntimeError(
                "AI service returned an empty response"
            )

        return content


# =================================
# Service Initialization
# =================================
ai_service = AIService()
