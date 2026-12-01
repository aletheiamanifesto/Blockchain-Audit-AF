"""Agente di triage: da sorgente + hint statici a ipotesi strutturate."""
from __future__ import annotations

import json
import re

from ..models import ContractSource, Hypothesis, Severity, StaticHint
from .llm import LLM

# Knowledge base compatta dei pattern. Estendere qui per coprire nuovi tipi.
_VULN_CATALOG = """
reentrancy, cross-function-reentrancy, read-only-reentrancy,
access-control (funzioni privilegiate senza modifier, initialize ripetibile),
oracle-manipulation (prezzo spot da AMM, flash-loan),
delegatecall-storage-collision, arbitrary-external-call (approval draining),
signature-replay (manca nonce/chainid/deadline, ecrecover==0, malleabilità),
unchecked-return-value, tx-origin-auth, integer-cast-truncation,
erc4626-inflation, rounding/precision, dos (unbounded loop, push-payment),
weak-randomness, flash-loan-governance, forced-ether-invariant,
fee-on-transfer/rebasing, abi-encodePacked-collision, msg-value-in-loop
""".strip()

_SYSTEM = """Sei un auditor senior di smart contract. Analizzi codice Solidity e
produci IPOTESI di vulnerabilità, non conclusioni. Sei conciso e rigoroso: non
inventare funzioni o righe che non esistono. Preferisci pochi finding solidi a
molti incerti. Rispondi SOLO con JSON valido, nessun testo attorno."""

_USER_TEMPLATE = """Catalogo dei tipi di vulnerabilità da considerare:
{catalog}

Hint dall'analisi statica (Slither), possono essere incompleti o rumorosi:
{hints}

Codice del contratto:
```solidity
{code}
```

Restituisci un array JSON di ipotesi. Ogni elemento:
{{
  "vuln_type": "<uno dei tipi del catalogo>",
  "severity": "critical|high|medium|low|info",
  "function": "<nome funzione o ''>",
  "line": <numero riga o null>,
  "rationale": "<perché sospetti questa vulnerabilità, 1-2 frasi>",
  "preconditions": ["<condizioni necessarie all'attacco>"],
  "attack_sketch": "<passi dell'attacco in linguaggio naturale>"
}}
Massimo 8 ipotesi, ordinate per severità decrescente. Solo JSON."""


def _hints_block(hints: list[StaticHint]) -> str:
    if not hints:
        return "(nessuno)"
    return "\n".join(f"- [{h.severity.value}] {h.detector} @ {h.location}: "
                     f"{h.description[:160]}" for h in hints[:30])


def _extract_json(text: str) -> list[dict]:
    """Estrae il primo array JSON dalla risposta, tollerante a code-fence."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end == -1:
        return []
    try:
        return json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return []


def triage(source: ContractSource, hints: list[StaticHint],
           llm: LLM | None = None) -> list[Hypothesis]:
    llm = llm or LLM()
    user = _USER_TEMPLATE.format(
        catalog=_VULN_CATALOG,
        hints=_hints_block(hints),
        code=source.merged()[:40000],  # limite di contesto; chunking = TODO
    )
    raw = llm.complete(_SYSTEM, user, max_tokens=4096)
    hyps: list[Hypothesis] = []
    for item in _extract_json(raw):
        try:
            item.setdefault("severity", "info")
            hyps.append(Hypothesis(**item))
        except Exception:  # noqa: BLE001 - scarta elementi malformati
            continue
    # ordina per severità
    order = {s: i for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}
    hyps.sort(key=lambda h: order.get(h.severity, 99))
    return hyps
