"""Percorso B: ricostruire un "sorgente" analizzabile dal solo BYTECODE.

Molti contratti freschi o malevoli non hanno sorgente verificato su explorer.
Il muro `no_source` si aggira cosi':

  1. recupero dell'ABI dal bytecode (evmole): selettori, argomenti, mutabilita';
  2. decompilazione opzionale (heimdall, se installato) -> pseudo-Solidity leggibile;
  3. un'interfaccia Solidity sintetica + un riassunto statico, impacchettati come
     ContractSource(source_kind="bytecode").

Il punto chiave: la CONFERMA di una vulnerabilita' non richiede il sorgente. Il
PoC fa fork della chain e interagisce col bytecode gia' deployato all'indirizzo
reale; l'ABI recuperata serve solo a sapere quali funzioni chiamare. Qui si
prepara il materiale a monte; il PoC su fork (verifica empirica) resta a valle.

Nessuna dipendenza obbligatoria: senza evmole si ripiega sull'estrazione grezza
dei selettori; senza heimdall si salta la decompilazione. Il modulo non solleva
mai per uno strumento mancante.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..models import ContractSource


def fetch_bytecode(address: str, rpc_url: str, block: str = "latest") -> str:
    """eth_getCode via requests (stesso percorso proxy del resto di baaf)."""
    import requests  # dipendenza gia' usata dal collector

    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, block]}
    resp = requests.post(rpc_url, json=payload, timeout=20)
    resp.raise_for_status()
    code = (resp.json() or {}).get("result") or "0x"
    if code in ("0x", "") or not code.startswith("0x"):
        raise RuntimeError(f"nessun bytecode a {address} (code={code!r})")
    return code

# firme note: selettore (hex, senza 0x) -> firma leggibile. Lista corta e curata
# dei selettori piu' comuni, per rendere l'interfaccia ricostruita leggibile.
KNOWN_SELECTORS: dict[str, str] = {
    "a9059cbb": "transfer(address,uint256)",
    "23b872dd": "transferFrom(address,address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "70a08231": "balanceOf(address)",
    "18160ddd": "totalSupply()",
    "dd62ed3e": "allowance(address,address)",
    "40c10f19": "mint(address,uint256)",
    "a0712d68": "mint(uint256)",
    "42966c68": "burn(uint256)",
    "8da5cb5b": "owner()",
    "f2fde38b": "transferOwnership(address)",
    "715018a6": "renounceOwnership()",
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
    "8129fc1c": "initialize()",
    "c4d66de8": "initialize(address)",
    "d0e30db0": "deposit()",
    "2e1a7d4d": "withdraw(uint256)",
    "3ccfd60b": "withdraw()",
    "51cff8d9": "withdraw(address)",
    "e8e33700": "addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)",
    "022c0d9f": "swap(uint256,uint256,address,bytes)",
    "128acb08": "swap(address,bool,int256,uint160,bytes)",
    "5c975abb": "paused()",
    "8456cb59": "pause()",
    "3f4ba83a": "unpause()",
    "01ffc9a7": "supportsInterface(bytes4)",
}


@dataclass
class RecoveredFn:
    selector: str                 # 8 hex, senza 0x
    signature: str | None = None  # firma leggibile se nota
    arguments: str = ""           # tipi degli argomenti dedotti (es. "address,uint256")
    mutability: str = "nonpayable"

    @property
    def name(self) -> str:
        if self.signature:
            return self.signature.split("(")[0]
        return f"fn_{self.selector}"

    def as_interface_line(self) -> str:
        """Riga di interfaccia Solidity chiamabile (best-effort)."""
        if self.signature and "(" in self.signature:
            args = self.signature.split("(", 1)[1].rstrip(")")
        else:
            args = self.arguments
        params = ", ".join(
            f"{t.strip()} a{i}" for i, t in enumerate(args.split(",")) if t.strip()
        )
        mut = {"view": " view", "pure": " pure", "payable": " payable"}.get(self.mutability, "")
        return f"    function {self.name}({params}) external{mut};"


@dataclass
class BytecodeRecovery:
    address: str
    chain: str
    code: str                     # 0x...
    functions: list[RecoveredFn] = field(default_factory=list)
    decompiled: str | None = None
    is_proxy: bool = False
    tools: dict[str, bool] = field(default_factory=dict)  # quali strumenti erano presenti

    @property
    def size_bytes(self) -> int:
        body = self.code[2:] if self.code.startswith("0x") else self.code
        return len(body) // 2


# --------------------------------------------------------------------------- #
# recupero dell'ABI dal bytecode
# --------------------------------------------------------------------------- #
def recover_functions(code: str) -> tuple[list[RecoveredFn], bool, bool]:
    """Ritorna (funzioni, is_proxy, used_evmole)."""
    body = code[2:] if code.startswith("0x") else code
    try:
        import evmole  # type: ignore

        info = evmole.contract_info(
            bytes.fromhex(body), selectors=True, arguments=True, state_mutability=True
        )
        fns: list[RecoveredFn] = []
        for f in info.functions:
            sel = f.selector.lower()
            fns.append(
                RecoveredFn(
                    selector=sel,
                    signature=KNOWN_SELECTORS.get(sel),
                    arguments=getattr(f, "arguments", "") or "",
                    mutability=getattr(f, "state_mutability", "nonpayable") or "nonpayable",
                )
            )
        is_proxy = bool(getattr(info, "proxy", None))
        return fns, is_proxy, True
    except ModuleNotFoundError:
        # ripiego: estrai i selettori col pattern PUSH4 ... EQ (senza evmole)
        return _recover_selectors_raw(body), False, False
    except Exception:  # noqa: BLE001 - evmole non deve mai far cadere il deep stage
        return _recover_selectors_raw(body), False, False


def _recover_selectors_raw(body: str) -> list[RecoveredFn]:
    """Fallback puro: PUSH4 <sel> seguito da EQ (0x14). Niente argomenti/mutabilita'."""
    code = bytes.fromhex(body)
    seen: dict[str, RecoveredFn] = {}
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        if op == 0x63 and i + 5 < n and code[i + 5] == 0x14:  # PUSH4 ... EQ
            sel = code[i + 1 : i + 5].hex()
            seen.setdefault(sel, RecoveredFn(selector=sel, signature=KNOWN_SELECTORS.get(sel)))
            i += 5
        elif 0x60 <= op <= 0x7F:  # PUSHn: salta i dati
            i += 1 + (op - 0x60 + 1)
        else:
            i += 1
    return list(seen.values())


# --------------------------------------------------------------------------- #
# decompilazione opzionale (heimdall)
# --------------------------------------------------------------------------- #
def decompile(code: str, timeout_s: int = 90) -> str | None:
    """pseudo-Solidity via heimdall, se il binario e' sul PATH; altrimenti None."""
    exe = shutil.which("heimdall")
    if not exe:
        return None
    body = code if code.startswith("0x") else "0x" + code
    with tempfile.TemporaryDirectory() as d:
        try:
            subprocess.run(
                [exe, "decompile", body, "-o", d, "--include-solidity"],
                check=True, capture_output=True, timeout=timeout_s, text=True,
            )
        except Exception:  # noqa: BLE001 - decompilazione best-effort
            return None
        for cand in ("decompiled.sol", "contract.sol"):
            p = Path(d) / cand
            if p.exists():
                return p.read_text(errors="replace")[:60_000]
        sols = list(Path(d).rglob("*.sol"))
        if sols:
            return sols[0].read_text(errors="replace")[:60_000]
    return None


# --------------------------------------------------------------------------- #
# ricostruzione
# --------------------------------------------------------------------------- #
def recover(address: str, chain: str, code: str, with_decompile: bool = True) -> BytecodeRecovery:
    fns, is_proxy, used_evmole = recover_functions(code)
    fns.sort(key=lambda f: (f.signature is None, f.selector))
    dec = decompile(code) if with_decompile else None
    return BytecodeRecovery(
        address=address, chain=chain, code=code, functions=fns,
        decompiled=dec, is_proxy=is_proxy,
        tools={"evmole": used_evmole, "heimdall": dec is not None},
    )


def _interface(rec: BytecodeRecovery) -> str:
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity >=0.8.0;",
        "",
        f"// Interfaccia RICOSTRUITA dal bytecode di {rec.address} ({rec.chain}).",
        "// NON e' il sorgente verificato: firme note risolte, le altre sono fn_<selettore>.",
        f"// strumenti: evmole={rec.tools.get('evmole')} heimdall={rec.tools.get('heimdall')}",
        "interface IRecovered {",
    ]
    lines += [f.as_interface_line() for f in rec.functions] or ["    // nessuna funzione rilevata"]
    lines.append("}")
    return "\n".join(lines)


def _summary(rec: BytecodeRecovery) -> str:
    known = [f.signature for f in rec.functions if f.signature]
    unknown = [f.selector for f in rec.functions if not f.signature]
    known_lines = [f"- {s}" for s in known] if known else ["- (nessuna)"]
    out = [
        f"# Ricostruzione da bytecode — {rec.address} ({rec.chain})",
        "",
        f"- dimensione: {rec.size_bytes} byte",
        f"- proxy (evmole): {rec.is_proxy}",
        f"- funzioni rilevate: {len(rec.functions)} "
        f"({len(known)} note, {len(unknown)} sconosciute)",
        "",
        "## Funzioni note",
        *known_lines,
        "",
        "## Selettori sconosciuti",
        ("- " + ", ".join(unknown)) if unknown else "- (nessuno)",
    ]
    return "\n".join(out)


def reconstruct_source(address: str, chain: str, code: str) -> ContractSource:
    """Impacchetta la ricostruzione come ContractSource(source_kind="bytecode")."""
    rec = recover(address, chain, code)
    files = {
        "IRecovered.sol": _interface(rec),   # unico .sol: compila (interfaccia)
        "RECOVERY.md": _summary(rec),         # .md: ignorato dal compilatore
    }
    if rec.decompiled:
        # .txt, NON .sol: la pseudo-source non compila, ma resta leggibile da LLM/triage
        files["Decompiled.txt"] = rec.decompiled
    return ContractSource(
        name=f"recovered_{address[:10]}", address=address, chain=chain,
        source_kind="bytecode", files=files,
    )


def recovery_meta(address: str, chain: str, code: str) -> dict:
    """Riepilogo strutturato per DeepResult.tool_findings (no file su disco)."""
    rec = recover(address, chain, code, with_decompile=False)
    return {
        "kind": "bytecode_recovery",
        "functions": len(rec.functions),
        "known": sorted(f.signature for f in rec.functions if f.signature),
        "unknown_selectors": sorted(f.selector for f in rec.functions if not f.signature),
        "is_proxy": rec.is_proxy,
        "tools": rec.tools,
    }
