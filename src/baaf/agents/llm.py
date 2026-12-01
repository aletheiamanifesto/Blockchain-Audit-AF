"""Wrapper minimale sul client Anthropic. È l'unico punto che parla con l'LLM."""
from __future__ import annotations

from ..config import CONFIG


class LLM:
    def __init__(self, model: str | None = None):
        CONFIG.require_llm()
        # import ritardato: il pacchetto anthropic serve solo quando si usa l'LLM
        from anthropic import Anthropic

        self.client = Anthropic(api_key=CONFIG.anthropic_api_key)
        self.model = model or CONFIG.model

    def complete(self, system: str, user: str, max_tokens: int = 4096) -> str:
        """Una singola richiesta non-stream. Ritorna il testo concatenato."""
        resp = self.client.messages.create(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        )
