"""Fuzzing / Invariant agent.

Seconda fonte dinamica accanto al PoC mirato: invece di costruire un singolo
exploit, genera un *harness* (handler + invarianti) e lascia che il fuzzer di
Foundry provi sequenze casuali di transazioni finché una proprietà si rompe.
Quando succede, Foundry riduce (shrink) la sequenza al controesempio minimo.

Parti deterministiche (qui): libreria di invarianti generiche + template per
pattern DeFi, runner, parser del controesempio con statistiche e spiegazione.
La scrittura dell'handler su misura per un contratto arbitrario è compito
dell'LLM (come per i PoC); per le forme note bastano i template.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..executor import FoundryWorkspace

# Proprietà generiche riusabili: molti bug violano una di queste.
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

# Template di proprietà per pattern DeFi comuni: l'agente le istanzia sul target.
DEFI_PROPERTY_TEMPLATES: dict[str, list[str]] = {
    "amm": [
        "constant product: x*y non deve diminuire dopo swap+fee (k_after >= k_before)",
        "nessun free lunch: un swap A->B->A nello stesso blocco non deve restituire piu input",
        "la somma delle quote LP deve corrispondere alle reserve detenute",
        "mint/burn di LP devono conservare il valore pro-quota (no dilution gratuita)",
    ],
    "lending": [
        "solvenza globale: totalCollateralValue >= totalDebtValue in ogni stato",
        "una posizione sana (HF>1) non deve essere liquidabile",
        "una posizione malsana (HF<1) deve restare liquidabile (no liquidazioni bloccate)",
        "il bonus di liquidazione non deve rendere il protocollo insolvente",
        "interest index monotono non decrescente nel tempo",
    ],
    "oracle": [
        "il prezzo usato deve stare entro una banda rispetto a un riferimento robusto (TWAP)",
        "un prezzo stantio (updatedAt troppo vecchio) non deve essere accettato",
        "un singolo blocco non deve poter spostare il prezzo oltre una soglia",
    ],
    "vault": [
        "convertToAssets(convertToShares(x)) <= x (arrotondamento a favore del protocollo)",
        "totalAssets >= somma di cio che tutti gli utenti possono riscattare",
        "il primo deposito non deve permettere di rubare ai successivi (no inflation)",
    ],
    "staking": [
        "sum(reward debt) <= reward distribuibili (no over-accrual)",
        "unstake(stake(x)) non deve restituire piu di x + reward dovute",
    ],
}


@dataclass
class FuzzResult:
    passed: bool
    invariant: str = ""
    reason: str = ""
    sequence: list[str] = field(default_factory=list)  # calldata del controesempio
    runs: int = 0
    calls: int = 0
    reverts: int = 0
    raw: str = ""

    @property
    def is_counterexample(self) -> bool:
        return not self.passed and bool(self.sequence or self.reason)

    def explain(self) -> str:
        """Spiegazione leggibile dell'esito, adatta al report."""
        if self.passed:
            return (f"Nessuna violazione in {self.runs} run "
                    f"({self.calls} chiamate). L'invariante regge nel budget dato "
                    "(assenza di controesempi, non prova di correttezza).")
        if not self.is_counterexample:
            return "Esecuzione non conclusa o output non interpretabile."
        steps = "\n".join(f"    {i + 1}. {c}" for i, c in enumerate(self.sequence))
        return (
            f"Invariante '{self.invariant}' VIOLATA: {self.reason}\n"
            f"  Sequenza minima (shrunk) che la rompe:\n{steps}\n"
            f"  → riproducibile deterministicamente: è un finding reale, non un falso positivo."
        )


_FAIL_RE = re.compile(r"\[FAIL:\s*(.*?)\]")
_INV_RE = re.compile(r"(invariant_\w+)\s*\(\)")
_CALL_RE = re.compile(r"calldata=(\S+)\s+args=(\[.*\])")
_STATS_RE = re.compile(r"runs:\s*(\d+),\s*calls:\s*(\d+),\s*reverts:\s*(\d+)")


def parse_counterexample(output: str) -> FuzzResult:
    """Estrae invariante violata, motivo, sequenza e statistiche dall'output forge."""
    runs = calls = reverts = 0
    ms = _STATS_RE.search(output)
    if ms:
        runs, calls, reverts = (int(ms.group(i)) for i in (1, 2, 3))

    passed = "Suite result: ok" in output and "FAIL" not in output
    if passed:
        return FuzzResult(passed=True, runs=runs, calls=calls, reverts=reverts, raw=output)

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
        sequence.append(f"{call} args={args}")

    return FuzzResult(
        passed=False, invariant=invariant, reason=reason, sequence=sequence,
        runs=runs, calls=calls, reverts=reverts, raw=output,
    )


def run_invariant_file(workspace: FoundryWorkspace, match_path: str) -> FuzzResult:
    """Esegue le invarianti nel file indicato e ritorna l'esito strutturato."""
    result = workspace.run(match_path=match_path)
    return parse_counterexample(result.output)
