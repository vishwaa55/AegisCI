import json
import os
import re
from typing import Any, Dict, List, Optional
from dotenv import load_dotenv

load_dotenv(override=True)


class LLMClient:
    """
    Unified LLM Client supporting Groq, OpenAI, and Anthropic.
    Optimized for Groq with fast structured output and patch generation.
    """

    def __init__(self):
        self.provider = os.getenv("DEFAULT_LLM_PROVIDER", "groq").lower()
        self.groq_api_key = os.getenv("GROQ_API_KEY", "")
        self.openai_api_key = os.getenv("OPENAI_API_KEY", "")
        self.anthropic_api_key = os.getenv("ANTHROPIC_API_KEY", "")

        # Models
        self.groq_model = os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b")
        self.openai_model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        self.anthropic_model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-haiku-20241022")

        # Bounded Request Timeout (enforced on client and call levels)
        self.timeout = float(os.getenv("LLM_REQUEST_TIMEOUT", os.getenv("GROQ_TIMEOUT_SECONDS", "60.0")))
        self.max_retries = int(os.getenv("LLM_MAX_RETRIES", "3"))

        self._init_clients()

    def _init_clients(self):
        self._groq_client = None
        self._openai_client = None
        self._anthropic_client = None

        if self.groq_api_key:
            try:
                from groq import Groq
                self._groq_client = Groq(api_key=self.groq_api_key, timeout=self.timeout)
            except Exception as e:
                print(f"[LLMClient] Warning: Failed to initialize Groq client: {e}")

        if self.openai_api_key:
            try:
                from openai import OpenAI
                self._openai_client = OpenAI(api_key=self.openai_api_key, timeout=self.timeout)
            except Exception as e:
                print(f"[LLMClient] Warning: Failed to initialize OpenAI client: {e}")

        if self.anthropic_api_key:
            try:
                from anthropic import Anthropic
                self._anthropic_client = Anthropic(api_key=self.anthropic_api_key, timeout=self.timeout)
            except Exception as e:
                print(f"[LLMClient] Warning: Failed to initialize Anthropic client: {e}")

    def generate_text(self, system_prompt: str, user_prompt: str, temperature: float = 0.2, timeout: Optional[float] = None) -> str:
        """Generate text using the configured provider with bounded timeout and rate limit backoff."""
        import time
        req_timeout = timeout or self.timeout
        for attempt in range(self.max_retries):
            try:
                if self.provider == "groq" and self._groq_client:
                    res = self._groq_client.chat.completions.create(
                        model=self.groq_model,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=temperature,
                        timeout=req_timeout,
                    )
                    return res.choices[0].message.content or ""

                elif self.provider == "openai" and self._openai_client:
                    res = self._openai_client.chat.completions.create(
                        model=self.openai_model,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=temperature,
                        timeout=req_timeout,
                    )
                    return res.choices[0].message.content or ""

                elif self.provider == "anthropic" and self._anthropic_client:
                    res = self._anthropic_client.messages.create(
                        model=self.anthropic_model,
                        max_tokens=4096,
                        system=system_prompt,
                        messages=[{"role": "user", "content": user_prompt}],
                        temperature=temperature,
                        timeout=req_timeout,
                    )
                    return res.content[0].text or ""

                # Fallback if primary is missing or failing: try any available client
                if self._groq_client:
                    res = self._groq_client.chat.completions.create(
                        model=self.groq_model,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=temperature,
                        timeout=req_timeout,
                    )
                    return res.choices[0].message.content or ""

                raise RuntimeError("No LLM provider client is configured with an active API key.")
            except Exception as e:
                err_str = str(e).lower()
                is_transient = any(code in err_str for code in ["429", "rate limit", "tokens per minute", "tokens per day", "tpd", "503", "504", "server_error", "timeout", "timed out"])
                is_non_retryable = any(code in err_str for code in ["400", "401", "403", "404", "422", "invalid_api_key", "authentication"])
                if is_transient and not is_non_retryable and attempt < self.max_retries - 1:
                    wait_sec = min(2.0 * (2 ** attempt), 10.0)
                    m = re.search(r"try again in (?:(\d+)m)?([\d\.]+)s", err_str)
                    if m:
                        wait_sec = (int(m.group(1) or 0) * 60) + float(m.group(2)) + 2.0
                    time.sleep(wait_sec)
                    continue
                scrubbed_msg = re.sub(r"gsk_[A-Za-z0-9]+", "gsk_***", str(e))
                scrubbed_msg = re.sub(r"sk-[A-Za-z0-9]+", "sk-***", scrubbed_msg)
                raise RuntimeError(scrubbed_msg) from None

    def generate_json(self, system_prompt: str, user_prompt: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        """Generate structured JSON object using the configured provider with bounded timeout."""
        import time
        req_timeout = timeout or self.timeout
        for attempt in range(self.max_retries):
            try:
                if self.provider == "groq" and self._groq_client:
                    res = self._groq_client.chat.completions.create(
                        model=self.groq_model,
                        response_format={"type": "json_object"},
                        messages=[
                            {"role": "system", "content": system_prompt + "\nYou MUST return valid JSON."},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=0.1,
                        timeout=req_timeout,
                    )
                    raw = res.choices[0].message.content or "{}"
                    return self._parse_json(raw)

                elif self.provider == "openai" and self._openai_client:
                    res = self._openai_client.chat.completions.create(
                        model=self.openai_model,
                        response_format={"type": "json_object"},
                        messages=[
                            {"role": "system", "content": system_prompt + "\nYou MUST return valid JSON."},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=0.1,
                        timeout=req_timeout,
                    )
                    raw = res.choices[0].message.content or "{}"
                    return self._parse_json(raw)

                # Fallback: prompt to return json and parse
                text = self.generate_text(system_prompt + "\nReturn ONLY valid JSON format with no markdown wrappers.", user_prompt, temperature=0.1, timeout=req_timeout)
                return self._parse_json(text)
            except Exception as e:
                err_str = str(e).lower()
                is_transient = any(code in err_str for code in ["429", "rate limit", "tokens per minute", "tokens per day", "tpd", "503", "504", "server_error", "timeout", "timed out"])
                is_non_retryable = any(code in err_str for code in ["400", "401", "403", "404", "422", "invalid_api_key", "authentication"])
                if is_transient and not is_non_retryable and attempt < self.max_retries - 1:
                    wait_sec = min(2.0 * (2 ** attempt), 10.0)
                    m = re.search(r"try again in (?:(\d+)m)?([\d\.]+)s", err_str)
                    if m:
                        wait_sec = (int(m.group(1) or 0) * 60) + float(m.group(2)) + 2.0
                    time.sleep(wait_sec)
                    continue
                scrubbed_msg = re.sub(r"gsk_[A-Za-z0-9]+", "gsk_***", str(e))
                scrubbed_msg = re.sub(r"sk-[A-Za-z0-9]+", "sk-***", scrubbed_msg)
                raise RuntimeError(scrubbed_msg) from None

    def _parse_json(self, text: str) -> Dict[str, Any]:
        """Extract and parse JSON from LLM output even if surrounded by markdown code fences."""
        cleaned = text.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()

        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            # Try regex to locate first { and last }
            match = re.search(r'\{.*\}', cleaned, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(0))
                except Exception:
                    pass
            return {"error": "Failed to parse JSON", "raw": text}
