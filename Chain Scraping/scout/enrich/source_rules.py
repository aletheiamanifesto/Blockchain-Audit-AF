"""Matcher *source-grade* sul Solidity verificato (via source ingestion).

Chiudono i buchi di recall che il fast-path bytecode **non** vede per il limite del
CFG shallow-range (logica fattorizzata fuori dal range del selettore via jump-table):
  - S-R11: tasso derivato dal saldo on-chain in modo CROSS-FUNCTION (cToken: il saldo
    e' letto in `getCashPrior()`, non nella funzione di tasso) — il caso che il bytecode manca.
  - S-R10/S-R12: mint/burn che cambiano la supply senza access control, anche quando
    l'SSTORE e' in una funzione interna fattorizzata.

Onesta': NON e' un analizzatore generale ne' un AST-walker. Sono matcher MIRATI su
pattern noti, su source-text ripulito dai commenti, volutamente CONSERVATIVI (in dubbio
non scattano: preferiscono la precisione). Sono *source-grade* (confidence > del bytecode
WATCH) ma restano segnali di routing: il verdetto arriva dal deep stage su fork. Girano
solo quando il source verificato e' disponibile.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from scout.ingest.source import SourceBundle

# modificatori/guardie che indicano una funzione PROTETTA (in dubbio -> protetta)
_GUARD_MODIFIERS = re.compile(
    r"\b(only[A-Z]\w*|onlyRole|onlyOwner|onlyAdmin|onlyMinter|onlyGovernance|requiresAuth|auth)\b"
)
_GUARD_BODY = re.compile(
    r"(msg\.sender|_checkRole|hasRole|_checkOwner|_onlyOwner|require\s*\(\s*owner|"
    r"AccessControl|_authorize|whenNotPaused\s*\()"
)
_SUPPLY_WRITE = re.compile(
    r"(totalSupply\s*[-+]?=|_mint\s*\(|_burn\s*\(|_update\s*\(|"
    r"balances?\s*\[[^\]]+\]\s*[-+]?=|_balances\s*\[[^\]]+\]\s*[-+]?=)"
)
_SELF_BALANCE_READ = re.compile(r"\.balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)")


@dataclass
class SourceSignal:
    rule_id: str
    severity: str
    confidence: float
    title: str
    grade: str = "source"
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id, "severity": self.severity, "confidence": self.confidence,
            "title": self.title, "grade": self.grade, "evidence": self.evidence,
        }


def strip_comments(sol: str) -> str:
    """Rimuove commenti di linea e di blocco (best-effort, non tocca il resto)."""
    sol = re.sub(r"/\*.*?\*/", " ", sol, flags=re.S)
    sol = re.sub(r"//[^\n]*", " ", sol)
    return sol


@dataclass
class _Func:
    name: str
    header: str   # da `function` fino a `{`
    body: str     # tra le graffe bilanciate


def functions(sol: str) -> list[_Func]:
    """Estrae (name, header, body) di ogni funzione, con bilanciamento delle graffe."""
    out: list[_Func] = []
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", sol):
        name = m.group(1)
        # trova la `{` di apertura del corpo (dopo la firma; salta le funzioni astratte ';')
        i = sol.find("{", m.end())
        semi = sol.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue  # dichiarazione senza corpo (interface/abstract)
        header = sol[m.start():i]
        depth, j = 0, i
        while j < len(sol):
            if sol[j] == "{":
                depth += 1
            elif sol[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append(_Func(name=name, header=header, body=sol[i + 1:j]))
    return out


def _is_externally_callable(header: str) -> bool:
    return bool(re.search(r"\b(external|public)\b", header))


def _is_guarded(header: str, body: str) -> bool:
    return bool(_GUARD_MODIFIERS.search(header) or _GUARD_BODY.search(body))


def s_r11_ctoken_donation(bundle: SourceBundle) -> SourceSignal | None:
    """cToken-style: tasso di cambio derivato dal saldo on-chain letto CROSS-FUNCTION."""
    sol = strip_comments(bundle.source_text)
    if "exchangeRateStored" not in sol:
        return None
    for f in functions(sol):
        if f.name.startswith("getCash") and _SELF_BALANCE_READ.search(f.body):
            return SourceSignal(
                rule_id="R11_DONATION_MANIPULABLE_RATE", severity="medium", confidence=0.65,
                title="tasso derivato dal saldo on-chain (cToken, cross-function via getCash*)",
                evidence={"function": f.name, "reads": "balanceOf(address(this))",
                          "note": "struttura donation-manipolabile; verdetto su fork (supply floor?)"},
            )
    return None


def _supply_change_signals(bundle: SourceBundle) -> list[SourceSignal]:
    """mint/burn esternamente richiamabili che cambiano la supply SENZA guardia."""
    sol = strip_comments(bundle.source_text)
    out: list[SourceSignal] = []
    seen: set[str] = set()
    for f in functions(sol):
        low = f.name.lower()
        is_mint = low == "mint" or low.startswith("mint")
        is_burn = low == "burn" or low.startswith("burn")
        if not (is_mint or is_burn):
            continue
        if not _is_externally_callable(f.header):
            continue
        if not _SUPPLY_WRITE.search(f.body):
            continue
        if _is_guarded(f.header, f.body):
            continue  # protetta -> niente finding (conservativo)
        rule = "R10_UNPROTECTED_MINT" if is_mint else "R12_UNPROTECTED_BURN"
        if rule in seen:
            continue
        seen.add(rule)
        out.append(SourceSignal(
            rule_id=rule, severity="high", confidence=0.6,
            title=f"{'mint' if is_mint else 'burn'} non protetto (cambia la supply, nessuna guardia)",
            evidence={"function": f.name,
                      "note": "nessun modificatore only*/ruolo/owner ne' check msg.sender nel corpo"},
        ))
    return out


def analyze_source(bundle: SourceBundle) -> list[SourceSignal]:
    """Tutti i segnali source-grade per un bundle verificato."""
    if not bundle.source_text.strip():
        return []
    out: list[SourceSignal] = []
    r11 = s_r11_ctoken_donation(bundle)
    if r11:
        out.append(r11)
    out.extend(_supply_change_signals(bundle))
    return out
