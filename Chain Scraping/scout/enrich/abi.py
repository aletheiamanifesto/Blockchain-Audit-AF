"""Recupero ABI dal bytecode (offline, via evmole) + arricchimento dei segnali.

Il fast path individua una condizione (es. `mint()` non protetta) e la nomina con
una firma nota. Questo modulo conferma, SUL BYTECODE DEPLOYATO, che quel selettore
e' davvero una funzione dispatchata, e ne ricava gli argomenti e la mutabilita' di
stato. E' cosi' che un finding passa da "sospetto" a "chiamabile": selettore esatto,
firma, payable/view/nonpayable, con evidenza `abi_recovery`.

Confine: e' solo recupero di interfaccia dal codice gia' on-chain. Non costruisce
calldata d'attacco, non stima profitto, non esegue nulla. Zero rete, zero chiavi,
zero costo: l'unica dipendenza e' `evmole`. Se evmole non c'e', le funzioni
degradano a no-op DICHIARATO (nessun crash, nessun valore inventato).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from eth_utils import keccak

from scout.contract.schema import Signal

# I selettori noti vivono gia' nelle regole: li riuso per NON duplicare (e non
# divergere). Le regole mappano selector(int) -> firma canonica "nome(tipi)".
from scout.fastpath.rules import (
    BURN_SELECTORS,
    INITIALIZERS,
    MINT_SELECTORS,
    OWNER_SETTERS,
    RATE_FN_SELECTORS,
    UPGRADE_SELECTORS,
    _SPOT_ORACLE_CALLS,
)

# Selettori ERC comuni: danno il NOME a funzioni che evmole trova ma che le tabelle
# delle regole (orientate alle vuln) non coprono. Il nome non e' nel bytecode: lo
# si risolve per selettore noto, altrimenti resta None e si mostra solo il selettore.
_ERC_COMMON: dict[int, str] = {
    0x06FDDE03: "name()",
    0x95D89B41: "symbol()",
    0x313CE567: "decimals()",
    0x18160DDD: "totalSupply()",
    0x70A08231: "balanceOf(address)",
    0xA9059CBB: "transfer(address,uint256)",
    0x23B872DD: "transferFrom(address,address,uint256)",
    0x095EA7B3: "approve(address,uint256)",
    0xDD62ED3E: "allowance(address,address)",
    0x40C10F19: "mint(address,uint256)",
    # ERC721 / ERC1155
    0x6352211E: "ownerOf(uint256)",
    0x081812FC: "getApproved(uint256)",
    0xA22CB465: "setApprovalForAll(address,bool)",
    0xE985E9C5: "isApprovedForAll(address,address)",
    0x42842E0E: "safeTransferFrom(address,address,uint256)",
    0xB88D4FDE: "safeTransferFrom(address,address,uint256,bytes)",
    0xF242432A: "safeTransferFrom(address,address,uint256,uint256,bytes)",
    0x2EB2C2D6: "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
    0x156E29F6: "mint(address,uint256,uint256)",
    # proxy / access control comuni
    0x5C60DA1B: "implementation()",
    0x8DA5CB5B: "owner()",
    0x01FFC9A7: "supportsInterface(bytes4)",
    0x52D1902D: "proxiableUUID()",
}

# Periphery DEX comune (Uniswap V3 / Slipstream NFT position manager & router):
# selettori canonici e stabili tra i fork (il selettore = keccak(firma), quindi un'entry
# qui nomina SOLO le funzioni che il bytecode espone davvero). Resi leggibili nel
# `target`/deep senza inventare nulla: niente qui tocca il giudizio, solo il nome.
_PERIPHERY_SELECTORS: dict[int, str] = {
    0xC45A0155: "factory()",
    0xAC9650D8: "multicall(bytes[])",
    0x49404B7C: "unwrapWETH9(uint256,address)",
    0x12210E8A: "refundETH()",
    0xDF2AB5BB: "sweepToken(address,uint256,address)",
    0xFC6F7865: "collect((uint256,address,uint128,uint128))",
    0x99FBAB88: "positions(uint256)",
    0x0C49CCBE: "decreaseLiquidity((uint256,uint128,uint256,uint256,uint256))",
    0x219F5D17: "increaseLiquidity((uint256,uint256,uint256,uint256,uint256,uint256))",
}


def _merge(*tables: dict[int, str]) -> dict[int, str]:
    out: dict[int, str] = {}
    for t in tables:
        out.update(t)
    return out


# Mappa selettore(int) -> firma canonica nota. L'ordine mette le tabelle vuln per
# prime, poi gli standard ERC: una collisione (rarissima) tiene la prima vista.
KNOWN_SELECTORS: dict[int, str] = _merge(
    _ERC_COMMON,
    _PERIPHERY_SELECTORS,
    RATE_FN_SELECTORS,
    _SPOT_ORACLE_CALLS,
    OWNER_SETTERS,
    UPGRADE_SELECTORS,
    MINT_SELECTORS,
    BURN_SELECTORS,
    INITIALIZERS,
)


def evmole_available() -> bool:
    try:
        import evmole  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def selector_of(signature: str) -> str | None:
    """4-byte selector di una firma canonica 'nome(tipi)'. None se non e' una firma."""
    sig = signature.strip()
    if "(" not in sig or not sig.endswith(")"):
        return None
    return "0x" + keccak(text=sig)[:4].hex()


def _norm_selector(raw: Any) -> str:
    """evmole ritorna il selettore senza 0x e in minuscolo: lo normalizzo a 0x+8hex."""
    s = str(raw).lower()
    if s.startswith("0x"):
        s = s[2:]
    return "0x" + s.rjust(8, "0")[:8]


@dataclass(frozen=True)
class AbiFunction:
    """Una funzione ricostruita dal bytecode. `name`/`signature` sono None se il
    selettore non e' in nessuna tabella nota (il selettore e gli argomenti restano
    comunque certi, perche' vengono dal codice)."""

    selector: str                       # 0x + 8 hex
    arguments: str = ""                 # "address,uint256" oppure ""
    state_mutability: str = "unknown"   # payable|nonpayable|view|pure|unknown
    name: str | None = None
    signature: str | None = None        # "mint(address,uint256)" se il nome e' noto
    bytecode_offset: int | None = None
    args_mismatch: bool = False         # nome noto ma argomenti != quelli di evmole

    @property
    def canonical(self) -> str:
        """Sempre mostrabile: la firma nota, o 'selector(args_evmole)'."""
        if self.signature:
            return self.signature
        return f"{self.selector}({self.arguments})"

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "selector": self.selector,
            "arguments": self.arguments,
            "state_mutability": self.state_mutability,
            "signature": self.canonical,
        }
        if self.name:
            d["name"] = self.name
        if self.args_mismatch:
            d["args_mismatch"] = True
        return d


def _resolve_name(selector_hex: str, evmole_args: str) -> tuple[str | None, str | None, bool]:
    """Da selettore + argomenti evmole al (name, signature nota, args_mismatch).

    Il nome non e' nel bytecode: si prende dalla tabella nota per selettore. Se gli
    argomenti della firma nota divergono da quelli ricavati da evmole lo si segnala
    (senza mentire: i tipi certi restano quelli di evmole)."""
    sel_int = int(selector_hex, 16)
    known = KNOWN_SELECTORS.get(sel_int)
    if known is None:
        return None, None, False
    name = known.split("(", 1)[0]
    known_args = known[known.find("(") + 1: known.rfind(")")]
    mismatch = known_args != evmole_args
    return name, known, mismatch


def recover_abi(runtime: str | bytes) -> list[AbiFunction]:
    """ABI dal runtime bytecode via evmole. Lista ordinata per selettore.

    Non solleva: runtime vuoto/non-contratto o evmole assente -> lista vuota.
    """
    if not evmole_available():
        return []
    if isinstance(runtime, bytes):
        code = "0x" + runtime.hex()
    else:
        code = runtime if runtime.startswith("0x") else "0x" + runtime
    if len(code) <= 2:  # "0x" = EOA / nessun codice
        return []
    import evmole
    try:
        info = evmole.contract_info(
            code, selectors=True, arguments=True, state_mutability=True
        )
    except Exception:  # noqa: BLE001 - bytecode malformato: nessuna ABI, non un crash
        return []

    out: list[AbiFunction] = []
    for f in getattr(info, "functions", None) or []:
        sel = _norm_selector(getattr(f, "selector", ""))
        args = getattr(f, "arguments", None) or ""
        mut = getattr(f, "state_mutability", None) or "unknown"
        off = getattr(f, "bytecode_offset", None)
        name, sig, mismatch = _resolve_name(sel, args)
        out.append(AbiFunction(
            selector=sel, arguments=args, state_mutability=mut,
            name=name, signature=sig, bytecode_offset=off, args_mismatch=mismatch,
        ))
    out.sort(key=lambda a: a.selector)
    return out


def index_by_selector(funcs: list[AbiFunction]) -> dict[str, AbiFunction]:
    return {f.selector: f for f in funcs}


def callable_surface(funcs: list[AbiFunction], *, limit: int | None = None) -> list[dict[str, Any]]:
    """La superficie chiamabile (ABI compatta) per il report/deep.tool_findings."""
    items = funcs if limit is None else funcs[:limit]
    return [f.as_dict() for f in items]


@dataclass
class EnrichStats:
    functions_recovered: int = 0
    signals_total: int = 0
    signals_enriched: int = 0
    selectors_matched: int = 0
    unresolved: list[str] = field(default_factory=list)  # firme di segnale non trovate nel codice


def _signal_signatures(sig: Signal) -> list[str]:
    """Le firme a cui un segnale si riferisce: `function` + evidence['functions']."""
    out: list[str] = []
    if sig.function:
        out.append(sig.function)
    ev_fns = sig.evidence.get("functions") if isinstance(sig.evidence, dict) else None
    if isinstance(ev_fns, list):
        out.extend(str(x) for x in ev_fns)
    # unici, preservando l'ordine
    seen: set[str] = set()
    uniq: list[str] = []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


def enrich_signals(
    signals: list[Signal], funcs: list[AbiFunction]
) -> tuple[list[Signal], EnrichStats]:
    """Riempie selettore/funzione/evidenza di ogni segnale dalla ABI ricostruita.

    Per ogni firma citata dal segnale calcola il selettore (keccak) e la cerca nella
    ABI del bytecode. Match => la funzione e' confermata CHIAMABILE: si scrive
    `signal.selector`, si tiene `signal.function`, e si aggiunge
    `evidence['abi']` con selettore, argomenti e mutabilita' (fonte: evmole).

    Ritorna una NUOVA lista di segnali (gli originali non vengono mutati) + statistiche.
    """
    from scout.enrich.capability import derive_capability

    by_sel = index_by_selector(funcs)
    stats = EnrichStats(functions_recovered=len(funcs), signals_total=len(signals))
    out: list[Signal] = []

    for sig in signals:
        matched: list[AbiFunction] = []
        primary: AbiFunction | None = None
        for sg in _signal_signatures(sig):
            sel = selector_of(sg)
            if sel is None:
                continue
            fn = by_sel.get(sel)
            if fn is None:
                stats.unresolved.append(sg)
                continue
            if fn not in matched:
                matched.append(fn)
            # la primaria e' quella che corrisponde a signal.function, se c'e'
            if primary is None or (sig.function and sg == sig.function):
                primary = fn

        # function_source: 'evmole' se il selettore e' confermato nell'ABI, altrimenti
        # 'heuristic' (nome dedotto dalla tabella del fast path), None se niente funzione.
        if primary is not None:
            function_source = "evmole"
        elif sig.function:
            function_source = sig.function_source or "heuristic"
        else:
            function_source = sig.function_source

        # capability: derivata da (regola + ABI primaria). null + reason se manca.
        cap, reason = derive_capability(sig, primary)

        update: dict[str, Any] = {
            "function_source": function_source,
            "capability": cap,
            "capability_reason": reason,
        }

        if matched:
            new_ev = dict(sig.evidence) if isinstance(sig.evidence, dict) else {}
            new_ev["abi"] = [f.as_dict() for f in matched]
            new_ev["abi_source"] = "evmole"
            update["evidence"] = new_ev
            if primary is not None:
                update["selector"] = primary.selector
                if primary.signature and not sig.function:
                    update["function"] = primary.signature
            stats.signals_enriched += 1
            stats.selectors_matched += len(matched)

        out.append(sig.model_copy(update=update))

    return out, stats
