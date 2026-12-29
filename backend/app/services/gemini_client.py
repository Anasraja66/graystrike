"""
Lightweight Gemini API client for GrayStrike Stage 2 Orchestration & AI Support Chat.
Reads credentials exclusively from environment variables (GEMINI_API_KEY) and falls
back cleanly to deterministic responses whenever keys are unset or requests time out.
"""
from __future__ import annotations

import logging
import os
from typing import Iterable, Optional

import httpx

logger = logging.getLogger("graystrike.gemini")


def _extract_text_from_gemini_payload(data: dict) -> Optional[str]:
    candidates = data.get("candidates") or []
    for cand in candidates:
        parts = ((cand.get("content") or {}).get("parts")) or []
        texts = [str(p.get("text") or "").strip() for p in parts if isinstance(p, dict) and p.get("text")]
        if texts:
            return "\n".join(texts).strip()
    return None


class GeminiClient:
    """Safe async/sync wrapper around Gemini generateContent."""

    DEFAULT_MODEL = "gemini-2.5-flash"

    @staticmethod
    def is_configured() -> bool:
        key = os.getenv("GEMINI_API_KEY", "").strip()
        return bool(key and "your_" not in key.lower() and "change" not in key.lower())

    @classmethod
    def _model_name(cls) -> str:
        return (os.getenv("GEMINI_MODEL") or cls.DEFAULT_MODEL).strip() or cls.DEFAULT_MODEL

    @classmethod
    async def generate_support_reply(
        cls,
        message: str,
        *,
        current_domain: Optional[str] = None,
        security_score: Optional[int] = None,
    ) -> Optional[str]:
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not cls.is_configured():
            return None

        system_ctx = (
            "You are GrayStrike AI Support, a helpful, plain-English website security assistant for UK business owners and founders. "
            "Keep answers under 3 concise sentences, clear and non-technical unless asked. "
            "GrayStrike provides: Website Health Checks (0-100 score + Before/After Cyber Essentials PDF), "
            "1-Click Cloud Shield (Cloudflare/Nginx edge headers & rules), AI Agent & Bot Firewall (<1ms prompt-injection guard), "
            "Verify Fix Live (Stage 3 re-testing), and direct human engineer support tickets (WhatsApp, Email, Call)."
        )
        domain_line = f"\nUser active domain: {current_domain}" if current_domain else ""
        score_line = f"\nLatest security score: {security_score}/100" if security_score is not None else ""
        prompt = f"{system_ctx}{domain_line}{score_line}\n\nUser question: {message}"

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{cls._model_name()}:generateContent"
        try:
            async with httpx.AsyncClient(timeout=3.5) as client:
                resp = await client.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
            if resp.status_code == 200:
                return _extract_text_from_gemini_payload(resp.json())
            logger.warning("Gemini support-chat status=%s", resp.status_code)
        except Exception as exc:
            logger.warning("Gemini support-chat fallback triggered: %s", exc)
        return None

    @classmethod
    def synthesize_orchestration_rationale(
        cls,
        *,
        site_profile: str,
        selected_titles: Iterable[str],
        skipped_titles: Iterable[str],
    ) -> Optional[str]:
        """Optional crisp 1-sentence Stage 2 AI summary when GEMINI_API_KEY is configured."""
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not cls.is_configured():
            return None

        sel = ", ".join(list(selected_titles)[:4]) or "Core Web Shield"
        skp = ", ".join(list(skipped_titles)[:3]) or "none"
        prompt = (
            f"Write 1 short plain-English sentence (max 28 words) explaining why a security scan on a '{site_profile}' "
            f"prioritized ({sel}) and skipped ({skp}). Avoid jargon."
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{cls._model_name()}:generateContent"
        try:
            with httpx.Client(timeout=2.2) as client:
                resp = client.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
            if resp.status_code == 200:
                return _extract_text_from_gemini_payload(resp.json())
        except Exception:
            pass
        return None
