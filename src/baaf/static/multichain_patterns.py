"""Detector statici a pattern per le famiglie non-EVM (Solana/SVM, Move, Wasm).

Euristiche su testo (regex + predicati sul file), con i COMMENTI rimossi: un
controllo "manca X" non deve essere soddisfatto da una menzione di X in un commento.
Hanno piu falsi positivi/negativi dei detector EVM e NON sostituiscono gli strumenti
nativi (Anchor/Trident, Move Prover, SDK NEAR): servono a un primo triage.
"""
from __future__ import annotations

import re

from ..models import ContractSource, Severity, StaticHint

C, H, M, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO


def _strip_comments(code: str) -> str:
    """Rimuove commenti di blocco /* */ e di riga // (sufficiente per Rust/Move)."""
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    out = []
    for line in code.splitlines():
        out.append(line.split("//", 1)[0])
    return "\n".join(out)


def _hint(slug: str, sev: Severity, desc: str, path: str, line: int, snippet: str = "") -> StaticHint:
    tail = f" | `{snippet.strip()[:90]}`" if snippet else ""
    return StaticHint(detector=f"pattern:{slug}", severity=sev,
                      description=desc + tail, location=f"{path}:{line}")


def _scan_lines(code_only_lines: list[str], slug: str, sev: Severity, regex: str,
                desc: str, path: str, skip_if: str | None = None) -> list[StaticHint]:
    """Applica una regex riga per riga sul codice senza commenti (numeri di riga reali)."""
    rx = re.compile(regex, re.I)
    out: list[StaticHint] = []
    for i, line in enumerate(code_only_lines, 1):
        if skip_if and skip_if in line:
            continue
        if rx.search(line):
            out.append(_hint(slug, sev, desc, path, i, line))
    return out


# ---------------------------------------------------------------- Solana (SVM)
def run_solana_patterns(source: ContractSource) -> list[StaticHint]:
    out: list[StaticHint] = []
    for path, raw in source.files.items():
        nc = _strip_comments(raw)
        lines = nc.splitlines()
        out += _scan_lines(lines, "arbitrary-cpi", H, r"\binvoke(_signed)?\s*\(",
                           "CPI: verificare che il program_id target sia quello atteso", path)
        out += _scan_lines(lines, "integer-overflow-rust", H,
                           r"\w*(balance|lamports|amount|supply)\w*\s*(\+=|-=|\*=)",
                           "aritmetica su importo senza checked_* (overflow non panica in release)",
                           path, skip_if=".checked_")
        if "AccountInfo" in nc and "Signer<" not in nc and "is_signer" not in nc:
            out.append(_hint("missing-signer-check", C,
                             "AccountInfo usato come autorita senza Signer/is_signer", path, 1))
        if "AccountInfo" in nc and "Account<" not in nc and ".owner" not in nc and "has_one" not in nc:
            out.append(_hint("missing-owner-check", C,
                             "account deserializzato senza verifica di owner == program_id", path, 1))
    return out


# ---------------------------------------------------------------- Move
def run_move_patterns(source: ContractSource) -> list[StaticHint]:
    out: list[StaticHint] = []
    for path, raw in source.files.items():
        nc = _strip_comments(raw)
        lines = nc.splitlines()
        out += _scan_lines(lines, "ability-misuse", H,
                           r"struct\s+\w+\s+has\s+[^\{]*\b(copy|drop)\b",
                           "struct con ability copy/drop: pericoloso su tipi di valore/asset", path)
        out += _scan_lines(lines, "public-entry-overexposed", M, r"\bpublic\s+fun\b",
                           "public fun: valutare public(friend)/visibilita minima", path)
        if re.search(r"\b(public\s+)?entry\s+fun\b", nc) and "signer::address_of" not in nc:
            out.append(_hint("missing-signer-check", C,
                             "entry fun senza verifica signer::address_of", path, 1))
        if re.search(r"(Mint|Burn|Freeze)Capability", nc):
            out.append(_hint("capability-leak", H,
                             "capability privilegiata presente: verificarne la conservazione protetta",
                             path, 1))
    return out


# ---------------------------------------------------------------- Wasm (NEAR/CosmWasm)
def run_wasm_patterns(source: ContractSource) -> list[StaticHint]:
    out: list[StaticHint] = []
    for path, raw in source.files.items():
        nc = _strip_comments(raw)
        lines = nc.splitlines()
        out += _scan_lines(lines, "integer-overflow-wasm", H,
                           r"\w*(balance|amount|supply)\w*\s*(\+=|-=|\*=)",
                           "aritmetica su importo senza checked_* (overflow non panica in release)",
                           path, skip_if=".checked_")
        out += _scan_lines(lines, "callback-not-private", H, r"fn\s+\w*callback\w*",
                           "callback: verificare #[private] (puo essere chiamato dall'esterno)",
                           path) if "#[private]" not in nc else []
        near = "near_sdk" in nc or "#[near" in nc
        if near and "pub fn" in nc and "predecessor_account_id" not in nc:
            out.append(_hint("missing-predecessor-check", C,
                             "funzione NEAR senza check su predecessor_account_id", path, 1))
        cw = "MessageInfo" in nc or "DepsMut" in nc
        if cw and "info.sender" not in nc:
            out.append(_hint("missing-predecessor-check", C,
                             "handler CosmWasm senza verifica di info.sender", path, 1))
        if cw and "info.funds" not in nc:
            out.append(_hint("unchecked-funds-cosmwasm", H,
                             "handler CosmWasm che non verifica info.funds", path, 1))
        if re.search(r"PromiseResult|promise_result", nc) and "Failed" not in nc:
            out.append(_hint("promise-result-unchecked", H,
                             "esito della promise non gestito (manca il ramo Failed)", path, 1))
    return out


_DISPATCH = {
    "svm": run_solana_patterns,
    "move": run_move_patterns,
    "wasm": run_wasm_patterns,
}


def run_family_patterns(source: ContractSource, family: str) -> list[StaticHint]:
    fn = _DISPATCH.get(family.lower())
    return fn(source) if fn else []
