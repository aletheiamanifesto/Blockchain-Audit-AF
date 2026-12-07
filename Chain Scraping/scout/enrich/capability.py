"""Derivazione della `capability` di un segnale: la DESCRIZIONE dell'effetto.

Un finding, dopo il deep, deve dire cosa la funzione trovata PUO' fare e se e'
protetta — non come chiamarla. Questo modulo mappa (rule_id + ABI recuperata +
evidenza del bytecode) in un blocco `capability` a enum chiusi: effect, source,
guard, time_class, confirm, entry.

Confine: tassonomia di vulnerabilita' (lato audit). Niente calldata, niente
destinatario, niente stima di profitto. `amount` resta null (mai stimato); `confirm`
resta `unconfirmed` (la conferma e' il PoC su fork, non questo stadio offline);
`guard` non e' MAI `proven` per default (queste regole scattano sull'ASSENZA di
guardia). Deterministico: stesso segnale + stessa ABI -> stesso output.

Se un dato non c'e', la capability e' null con un `capability_reason` esplicito:
mai inventare un campo per "averlo pieno".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from scout.contract.schema import (
    Capability,
    CapConfirm,
    CapEffect,
    CapEntry,
    CapGuard,
    CapSource,
    Signal,
)
from scout.enrich.abi import AbiFunction


@dataclass(frozen=True)
class _Template:
    effect: str          # CapEffect.kind
    source: str          # CapSource.kind
    time_class: str      # race|persistent|camp
    source_detail: str
    base_guard: str = "none"   # guardia di base quando l'evidenza non dice altro; mai "proven"


# Mappa regola -> template dell'effetto. Solo regole con un effetto CHIARO su un
# singolo selettore. Le altre (contesto/anti-pattern/economiche) -> nessun template.
TEMPLATES: dict[str, _Template] = {
    "R01_UNPROTECTED_INIT": _Template(
        "pull", "hole", "race",
        "initialize()/reinitialize chiamabile una volta da chiunque (presa di controllo)"),
    "R06_UNPROTECTED_UPGRADE": _Template(
        "upgrade", "hole", "persistent",
        "msg.sender senza allowlist sul selettore di upgrade"),
    "R08_UNPROTECTED_SELFDESTRUCT": _Template(
        "selfdestruct", "hole", "persistent",
        "selfdestruct raggiungibile senza controllo su msg.sender"),
    "R10_UNPROTECTED_MINT": _Template(
        "mint", "hole", "persistent",
        "mint senza controllo su msg.sender: emissione arbitraria"),
    "R12_UNPROTECTED_BURN": _Template(
        "burn", "hole", "persistent",
        "burn senza controllo su msg.sender: distruzione arbitraria/desync contabile"),
    "R13_SPOT_PRICE_ORACLE": _Template(
        "arbitrary_call", "expr", "race",
        "prezzo da reserve/quote spot manipolabili (flash-loan) entro una tx",
        base_guard="weak"),
    "R14_CALLBACK_REENTRANCY_MINT": _Template(
        "mint", "hole", "race",
        "mint raggiungibile durante un callback (reentrancy) senza guardia"),
    "R15_ARBITRARY_EXTERNAL_CALL": _Template(
        "arbitrary_call", "hole", "persistent",
        "chiamata esterna con destinazione/calldata controllabili dal chiamante"),
    "R16_ALLOWANCE_SWEEP": _Template(
        "pull", "expr", "race",
        "transferFrom con `from` arbitrario: spende l'allowance concessa a questo contratto"),
}

# Regole senza template: perche' (onesto, non assente).
_NO_TEMPLATE_REASON: dict[str, str] = {
    "R03_DELEGATECALL":
        "delegatecall e' un contesto d'esecuzione, non un effetto su un singolo selettore",
    "R04_SELFDESTRUCT":
        "presenza opcode SELFDESTRUCT: segnale di routing, non effetto chiamabile (vedi R08)",
    "R05_TX_ORIGIN":
        "tx.origin e' un anti-pattern di autorizzazione, non un effetto",
    "R11_DONATION_MANIPULABLE_RATE":
        "manipolazione economica del tasso (donation): non un effetto su un singolo selettore",
}


def _derive_guard(signal: Signal, tmpl: _Template) -> CapGuard:
    """Status della guardia dall'evidenza del bytecode/ABI. Mai 'proven' per default:
    la regola e' scattata perche' una guardia NON e' stata trovata."""
    ev = signal.evidence if isinstance(signal.evidence, dict) else {}
    if ev.get("declassed") or ev.get("uups_context"):
        return CapGuard(status="weak",
                        evidence="contesto UUPS: guard `initializer`/`_authorizeUpgrade` "
                                 "atteso fuori dal range shallow del selettore")
    if ev.get("reads_caller") is False:
        return CapGuard(status="none",
                        evidence="nessun controllo su CALLER (msg.sender) nel corpo del selettore")
    if tmpl.base_guard == "weak":
        return CapGuard(status="weak",
                        evidence="protezione parziale/indiretta per questa classe "
                                 "(es. oracolo spot senza TWAP): conferma al fork")
    return CapGuard(status="none",
                    evidence="nessuna guardia rilevata sul selettore dal bytecode")


def _entry_from_abi(fn: AbiFunction) -> CapEntry:
    args = [a for a in fn.arguments.split(",") if a] if fn.arguments else []
    return CapEntry(
        selector=fn.selector,
        signature=fn.canonical,
        mutability=fn.state_mutability,
        args=args,
    )


def derive_capability(
    signal: Signal, abi_fn: Optional[AbiFunction]
) -> tuple[Capability | None, str | None]:
    """(capability, reason). Esattamente uno dei due e' valorizzato.

    - regola senza template            -> (None, reason)
    - template ma ABI non confermata    -> (None, reason)   [entry.selector sarebbe nullo]
    - template + ABI                    -> (Capability, None)
    """
    rule = signal.rule_id
    tmpl = TEMPLATES.get(rule)
    if tmpl is None:
        reason = _NO_TEMPLATE_REASON.get(rule, f"nessun template di capability per {rule}")
        return None, reason

    if abi_fn is None:
        return None, (f"ABI non recuperata per {rule}: selettore non confermato nel "
                      f"bytecode (nessuna entry chiamabile)")

    cap = Capability(
        rule_id=rule,
        effect=CapEffect(kind=tmpl.effect, target=None, amount=None),
        source=CapSource(kind=tmpl.source, detail=tmpl.source_detail),
        guard=_derive_guard(signal, tmpl),
        time_class=tmpl.time_class,
        confirm=CapConfirm(status="unconfirmed",
                           detail="conferma dinamica (PoC su fork) non eseguita in questo "
                                  "stadio offline"),
        entry=_entry_from_abi(abi_fn),
    )
    return cap, None


def has_template(rule_id: str) -> bool:
    return rule_id in TEMPLATES
