"""Fuzzing / Invariant agent.

Seconda fonte dinamica accanto al PoC mirato: invece di costruire un singolo
exploit, genera un *harness* (handler + invarianti) e lascia che il fuzzer di
Foundry provi sequenze casuali di transazioni finché una proprietà si rompe.
Quando succede, Foundry riduce (shrink) la sequenza al controesempio minimo.

Parti deterministiche (qui): libreria di invarianti generiche, runner e parser
del controesempio. La scrittura dell'handler su misura per un contratto arbitrario
è compito dell'LLM (come per i PoC); per le forme note bastano i template.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..executor import FoundryWorkspace

# Libreria di proprietà generiche riusabili: molti bug DeFi violano una di queste.
INVARIANT_TEMPLATES: dict[str, str] = {
    "supply_integrity":
        "la somma dei saldi deve eguagliare totalSupply "
        "(assertEq(sumBalances(), token.totalSupply()))",
    "eth_solvency":
        "il saldo ETH del contratto deve coprire la contabilità interna "
        "(assertGe(address(target).balance, totalAccounted()))",
    "token_solvency":
        "gli asset detenuti devono coprire le quote emesse "
        "(assertGe(asset.balanceOf(vault), totalRedeemable()))",
    "no_free_mint":
        "nessuna azione utente deve aumentare totalSupply senza un trasferimento in entrata",
    "monotonic_debt":
        "il debito totale non deve mai superare il collaterale totale valutato",
    "user_cannot_withdraw_more_than_deposited":
        "per ogni utente: prelevato cumulato <= depositato cumulato",
}


@dataclass
class FuzzResult:
    passed: bool
    invariant: str = ""
    reason: str = ""
    sequence: list[str] = field(default_factory=list)  # calldata del controesempio
    raw: str = ""

    @property
    def is_counterexample(self) -> bool:
        return not self.passed and bool(self.sequence or self.reason)


_FAIL_RE = re.compile(r"\[FAIL:\s*(.*?)\]")
_INV_RE = re.compile(r"(invariant_\w+)\s*\(\)")
_CALL_RE = re.compile(r"calldata=(\S+).*?args=\[([^\]]*)\]")


def parse_counterexample(output: str) -> FuzzResult:
    """Estrae invariante violata, motivo e sequenza di chiamate dall'output forge."""
    passed = "Suite result: ok" in output and "FAIL" not in output
    if passed:
        return FuzzResult(passed=True, raw=output)

    reason = ""
    m = _FAIL_RE.search(output)
    if m:
        reason = m.group(1).strip()

    invariant = ""
    mi = _INV_RE.search(output)
    if mi:
        invariant = mi.group(1)

    sequence: list[str] = []
    for cm in _CALL_RE.finditer(output):
        call, args = cm.group(1), cm.group(2).strip()
        sequence.append(f"{call} args=[{args}]" if args else call)

    return FuzzResult(
        passed=False, invariant=invariant, reason=reason, sequence=sequence, raw=output
    )


def run_invariant_file(workspace: FoundryWorkspace, match_path: str) -> FuzzResult:
    """Esegue le invarianti nel file indicato e ritorna l'esito strutturato."""
    result = workspace.run(match_path=match_path)
    return parse_counterexample(result.output)
