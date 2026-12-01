"""Detector statici a pattern (regex). Complementano Slither e funzionano
anche senza installarlo: utili per un primo triage rapido e offline.

NON sostituiscono Slither: hanno piu falsi positivi/negativi. Servono a dare
all'agente LLM dei segnali grezzi quando Slither non e disponibile.
"""
from __future__ import annotations

import re

from ..models import ContractSource, Severity, StaticHint

# (slug, severita, regex, descrizione). Ogni match diventa uno StaticHint.
_RULES: list[tuple[str, Severity, str, str]] = [
    ("reentrancy", Severity.HIGH,
     r"\.call\{[^}]*value[^}]*\}", "chiamata con valore (possibile reentrancy se lo stato si aggiorna dopo)"),
    ("arbitrary-delegatecall", Severity.HIGH,
     r"\bdelegatecall\b", "delegatecall presente: verificare destinazione e layout storage"),
    ("tx-origin-auth", Severity.HIGH,
     r"tx\.origin", "uso di tx.origin (usare msg.sender per l'autenticazione)"),
    ("weak-randomness", Severity.HIGH,
     r"block\.(timestamp|prevrandao|difficulty)|blockhash\s*\(", "fonte di randomness prevedibile"),
    ("ecrecover-zero", Severity.MEDIUM,
     r"\becrecover\s*\(", "ecrecover: verificare risultato != address(0) e malleabilita"),
    ("encode-packed-collision", Severity.MEDIUM,
     r"abi\.encodePacked\s*\(", "abi.encodePacked: rischio collisione con argomenti dinamici"),
    ("selfdestruct-exposed", Severity.HIGH,
     r"\b(selfdestruct|suicide)\s*\(", "selfdestruct: verificare access control"),
    ("unchecked-return-value", Severity.MEDIUM,
     r"\.(send|transfer)\s*\(", "send/transfer: valore di ritorno e gas fisso 2300"),
    ("integer-overflow", Severity.MEDIUM,
     r"\bunchecked\s*\{", "blocco unchecked: verificare assenza di overflow/underflow"),
    ("slippage-zero", Severity.HIGH,
     r"swap\w*\([^)]*,\s*0\s*,", "swap con amountOutMin=0 (slippage non protetto)"),
    ("oracle-spot-manipulation", Severity.HIGH,
     r"getReserves\s*\(\)", "prezzo da reserves AMM (manipolabile con flash loan)"),
    ("strict-equality-balance", Severity.MEDIUM,
     r"address\(this\)\.balance\s*==", "uguaglianza stretta su balance (rompibile con ETH forzato)"),
    ("price-staleness", Severity.MEDIUM,
     r"latestRoundData\s*\(\)", "oracolo: verificare updatedAt/answeredInRound (staleness)"),
    ("integer-cast-truncation", Severity.LOW,
     r"\buint(8|16|32|64|128)\s*\(", "cast a tipo piu piccolo: possibile troncamento"),
    ("floating-pragma", Severity.INFO,
     r"pragma\s+solidity\s+[\^>]", "pragma flottante: fissare la versione"),
    ("unprotected-initializer", Severity.HIGH,
     r"function\s+initialize\s*\(", "initialize(): verificare modifier initializer e _disableInitializers"),
]


def run_patterns(source: ContractSource) -> list[StaticHint]:
    hints: list[StaticHint] = []
    for path, code in source.files.items():
        lines = code.splitlines()
        for slug, sev, pattern, desc in _RULES:
            for m in re.finditer(pattern, code):
                line_no = code[: m.start()].count("\n") + 1
                snippet = lines[line_no - 1].strip()[:100] if line_no <= len(lines) else ""
                hints.append(
                    StaticHint(
                        detector=f"pattern:{slug}",
                        severity=sev,
                        description=f"{desc} | `{snippet}`",
                        location=f"{path}:{line_no}",
                    )
                )
    return hints
