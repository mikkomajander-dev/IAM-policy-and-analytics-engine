from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.config import settings


def _extract_json_block(text: str) -> Any:
    """Parse JSON from raw response or fenced ```json blocks."""
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    return json.loads(cleaned)


class LLMGateway:
    """Pluggable LLM client (OpenAI, Anthropic, Gemini, Ollama, OpenAI-compatible) with offline fallback."""

    def __init__(
        self,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.provider = (provider or settings.llm_provider or "none").lower().strip()
        self.model = model or settings.llm_model
        self.base_url = base_url or settings.llm_base_url
        self.api_key = api_key or settings.llm_api_key

    @property
    def is_enabled(self) -> bool:
        if self.provider in ("", "none", "offline", "heuristic"):
            return False
        if self.provider in ("ollama", "openai_compatible"):
            return bool(self.base_url or self.provider == "ollama")
        return bool(self.api_key)

    def complete_json(self, system_prompt: str, user_prompt: str) -> tuple[Any | None, str]:
        """Attempt structured JSON completion; returns (parsed_json | None, provider_used)."""
        if not self.is_enabled:
            return None, "heuristic_fallback"

        try:
            if self.provider in ("openai", "openai_compatible"):
                raw = self._call_openai_compat(system_prompt, user_prompt)
            elif self.provider == "ollama":
                raw = self._call_ollama(system_prompt, user_prompt)
            elif self.provider == "anthropic":
                raw = self._call_anthropic(system_prompt, user_prompt)
            elif self.provider == "gemini":
                raw = self._call_gemini(system_prompt, user_prompt)
            else:
                return None, "heuristic_fallback"
            return _extract_json_block(raw), self.provider
        except Exception:
            # Resilient fallback to deterministic heuristics if LLM is unreachable or errors
            return None, "heuristic_fallback"

    def _call_openai_compat(self, system_prompt: str, user_prompt: str) -> str:
        base = (self.base_url or "https://api.openai.com/v1").rstrip("/")
        model = self.model or "gpt-4o-mini"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            resp = client.post(f"{base}/chat/completions", headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]

    def _call_ollama(self, system_prompt: str, user_prompt: str) -> str:
        base = (self.base_url or "http://localhost:11434").rstrip("/")
        model = self.model or "llama3.1"
        payload = {
            "model": model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            resp = client.post(f"{base}/api/chat", json=payload)
            resp.raise_for_status()
            return resp.json()["message"]["content"]

    def _call_anthropic(self, system_prompt: str, user_prompt: str) -> str:
        model = self.model or "claude-3-5-sonnet-latest"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": model,
            "max_tokens": 4096,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            resp = client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> str:
        model = self.model or "gemini-2.0-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.api_key}"
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"]


llm_gateway = LLMGateway()
