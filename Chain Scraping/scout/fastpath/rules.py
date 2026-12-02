"""Regole statiche v1 (7 di 12 dell'MVP): ognuna ritorna Signal con evidence.

Contratto di una regola:
  - deve essere deterministica sul bytecode (stesso input => stesso output)
  - deve portare `confidence` onesta: una regola con 20% di FP non puo' avere 0.9
  - deve scrivere in `evidence` i fatti che l'hanno attivata, non solo un booleano
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scout.contract.schema import ProxyInfo, Severity, Signal
from scout.fastpath.disasm import Disassembly

CALLER, ORIGIN, SSTORE, SLOAD = 0x33, 0x32, 0x55, 0x54
DELEGATECALL, SELFDESTRUCT, CALLDATALOAD = 0xF4, 0xFF, 0x35

# selector noti
INITIALIZERS = {
    0x8129FC1C: "initialize()",
    0xC4D66DE8: "initialize(address)",
    0x485CC955: "initialize(address,address)",
    0x1794BBDD: "initialize(string,string)",
    0xF8C8765E: "initialize(address,address,address,address)",
}
OWNER_SETTERS = {
    0x8DA5CB5B: "owner()",
    0xF2FDE38B: "transferOwnership(address)",
    0x715018A6: "renounceOwnership()",
    0x3659CFE6: "upgradeTo(address)",
    0x4F1EF286: "upgradeToAndCall(address,bytes)",
}
# funzioni che sostituiscono il CODICE del contratto (takeover dell'implementazione)
UPGRADE_SELECTORS = {
    0x3659CFE6: "upgradeTo(address)",
    0x4F1EF286: "upgradeToAndCall(address,bytes)",
}
# funzioni che EMETTONO token (mint)
MINT_SELECTORS = {
    0x40C10F19: "mint(address,uint256)",
    0xA0712D68: "mint(uint256)",
    0x1249C58B: "mint()",
    0x94BF804D: "mint(uint256,address)",
}


@dataclass
class RuleContext:
    disasm: Disassembly
    proxy: ProxyInfo | None = None
    eip6780: bool = True
    verified: bool = False
    extra: dict = field(default_factory=dict)


def r01_unprotected_init(ctx: RuleContext) -> Signal | None:
    """initialize() scrive storage senza mai leggere CALLER => chiunque puo' prendere il controllo."""
    hits = []
    for selector, (start, end) in ctx.disasm.functions.items():
        if selector not in INITIALIZERS:
            continue
        if ctx.disasm.has_op(SSTORE, start, end) and not ctx.disasm.has_op(CALLER, start, end):
            hits.append(INITIALIZERS[selector])
    if not hits:
        return None
    confidence = 0.62 + (0.14 if ctx.proxy else 0.0) + (0.06 if not ctx.verified else 0.0)
    return Signal(
        rule_id="R01_UNPROTECTED_INIT",
        severity=Severity.CRITICAL if ctx.proxy else Severity.HIGH,
        confidence=round(min(confidence, 0.92), 2),
        title="initialize() senza access control" + (" su proxy upgradeable" if ctx.proxy else ""),
        function=hits[0],
        evidence={
            "functions": hits,
            "writes_storage": True,
            "reads_caller": False,
            "proxy_kind": ctx.proxy.kind if ctx.proxy else None,
        },
    )


def r03_delegatecall(ctx: RuleContext) -> Signal | None:
    """DELEGATECALL e' ovunque (OZ, multicall). Conta se il target e' dinamico."""
    if not ctx.disasm.has_op(DELEGATECALL):
        return None
    dynamic = ctx.disasm.has_op(CALLDATALOAD) and ctx.disasm.has_op(SLOAD)
    if ctx.proxy and ctx.proxy.kind in ("eip1967", "eip1822") and ctx.proxy.admin is None:
        return Signal(
            rule_id="R03_DELEGATECALL",
            severity=Severity.MEDIUM,
            confidence=0.55,
            title="proxy upgradeable senza admin visibile: upgrade potenzialmente permissionless",
            evidence={"proxy_kind": ctx.proxy.kind, "implementation": ctx.proxy.implementation},
        )
    if not ctx.proxy and dynamic:
        return Signal(
            rule_id="R03_DELEGATECALL",
            severity=Severity.LOW,
            confidence=0.40,
            title="delegatecall verso target dinamico (non proxy riconosciuto)",
            evidence={"has_calldataload": True, "has_sload": True},
        )
    return None


def r04_selfdestruct(ctx: RuleContext) -> Signal | None:
    """Post EIP-6780 il codice sopravvive: su L2 moderne e' un segnale debole."""
    if not ctx.disasm.has_op(SELFDESTRUCT):
        return None
    return Signal(
        rule_id="R04_SELFDESTRUCT",
        severity=Severity.LOW if ctx.eip6780 else Severity.MEDIUM,
        confidence=0.50 if ctx.eip6780 else 0.65,
        title="SELFDESTRUCT presente" + (" (post EIP-6780: non distrugge il codice)" if ctx.eip6780 else ""),
        evidence={"eip6780": ctx.eip6780},
    )


def r05_tx_origin(ctx: RuleContext) -> Signal | None:
    """ORIGIN da solo non e' una vulnerabilita': serve lo scope di funzione."""
    hits = [
        hex(sel)
        for sel, (start, end) in ctx.disasm.functions.items()
        if ctx.disasm.has_op(ORIGIN, start, end) and ctx.disasm.has_op(SSTORE, start, end)
    ]
    if not hits:
        if ctx.disasm.has_op(ORIGIN):
            return Signal(
                rule_id="R05_TX_ORIGIN",
                severity=Severity.INFO,
                confidence=0.35,
                title="tx.origin letto ma non in una funzione che scrive stato",
                evidence={"functions": []},
            )
        return None
    return Signal(
        rule_id="R05_TX_ORIGIN",
        severity=Severity.MEDIUM,
        confidence=0.58,
        title="tx.origin in funzione con side effect (possibile bypass di autorizzazione)",
        evidence={"functions": hits[:5]},
    )


def r06_unprotected_upgrade(ctx: RuleContext) -> Signal | None:
    """upgradeTo()/upgradeToAndCall() senza leggere CALLER => chiunque sostituisce il CODICE."""
    hits = [
        UPGRADE_SELECTORS[sel]
        for sel, (start, end) in ctx.disasm.functions.items()
        if sel in UPGRADE_SELECTORS and not ctx.disasm.has_op(CALLER, start, end)
    ]
    if not hits:
        return None
    confidence = 0.60 + (0.06 if not ctx.verified else 0.0)
    return Signal(
        rule_id="R06_UNPROTECTED_UPGRADE",
        severity=Severity.CRITICAL,
        confidence=round(min(confidence, 0.90), 2),
        title="funzione di upgrade senza access control: chiunque puo' sostituire il codice",
        function=hits[0],
        evidence={"functions": hits, "reads_caller": False},
    )


def r08_unprotected_selfdestruct(ctx: RuleContext) -> Signal | None:
    """SELFDESTRUCT dentro una funzione che non legge CALLER => distruzione da chiunque."""
    hits = [
        hex(sel)
        for sel, (start, end) in ctx.disasm.functions.items()
        if ctx.disasm.has_op(SELFDESTRUCT, start, end) and not ctx.disasm.has_op(CALLER, start, end)
    ]
    if not hits:
        return None
    return Signal(
        rule_id="R08_UNPROTECTED_SELFDESTRUCT",
        severity=Severity.HIGH,
        confidence=0.55,
        title="selfdestruct raggiungibile senza access control",
        evidence={"functions": hits[:5], "eip6780": ctx.eip6780},
    )


def r10_unprotected_mint(ctx: RuleContext) -> Signal | None:
    """mint() che scrive storage senza leggere CALLER => emissione arbitraria di token."""
    hits = [
        MINT_SELECTORS[sel]
        for sel, (start, end) in ctx.disasm.functions.items()
        if sel in MINT_SELECTORS
        and ctx.disasm.has_op(SSTORE, start, end)
        and not ctx.disasm.has_op(CALLER, start, end)
    ]
    if not hits:
        return None
    return Signal(
        rule_id="R10_UNPROTECTED_MINT",
        severity=Severity.HIGH,
        confidence=0.55,
        title="mint senza access control: emissione arbitraria di token",
        function=hits[0],
        evidence={"functions": hits},
    )


RULES = (
    r01_unprotected_init,
    r03_delegatecall,
    r04_selfdestruct,
    r05_tx_origin,
    r06_unprotected_upgrade,
    r08_unprotected_selfdestruct,
    r10_unprotected_mint,
)


def run_rules(ctx: RuleContext) -> list[Signal]:
    return [s for rule in RULES if (s := rule(ctx)) is not None]
