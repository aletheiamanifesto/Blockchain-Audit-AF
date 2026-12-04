"""Regole statiche v1 (7 di 12 dell'MVP): ognuna ritorna Signal con evidence.

Contratto di una regola:
  - deve essere deterministica sul bytecode (stesso input => stesso output)
  - deve portare `confidence` onesta: una regola con 20% di FP non puo' avere 0.9
  - deve scrivere in `evidence` i fatti che l'hanno attivata, non solo un booleano
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scout.contract.schema import ProxyInfo, Severity, Signal
from scout.fastpath.disasm import PUSH1, PUSH4, PUSH32, Disassembly

CALLER, ORIGIN, SSTORE, SLOAD = 0x33, 0x32, 0x55, 0x54
DELEGATECALL, SELFDESTRUCT, CALLDATALOAD = 0xF4, 0xFF, 0x35
ADDRESS, SELFBALANCE = 0x30, 0x47
JUMP, JUMPI = 0x56, 0x57
CALL = 0xF1

# balanceOf(address): se chiamata con ADDRESS (self), il contratto legge il PROPRIO saldo
_BALANCEOF = b"\x70\xa0\x82\x31"
# funzioni che espongono/derivano un tasso di cambio o prezzo delle share
RATE_FN_SELECTORS = {
    0xC6E6F592: "convertToShares(uint256)",
    0x07A2D13A: "convertToAssets(uint256)",
    0x01E1D114: "totalAssets()",
    0x182DF0F5: "exchangeRateStored()",
    0xBD6D894D: "exchangeRateCurrent()",
}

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
# firma ERC-1822: proxiableUUID() e' esposta SOLO da un'implementazione UUPS standard
# (OZ UUPSUpgradeable). La sua presenza dice che l'autorizzazione di upgrade/init e'
# il pattern UUPS: _authorizeUpgrade() e il modifier `initializer` sono funzioni
# interne FATTORIZZATE FUORI dal range shallow del selettore -> il nostro scan a
# bytecode non le vede (CALLER assente dal corpo). E' il falso positivo sistematico
# misurato dal vivo (R06/R01 su UUPS): in questo contesto NON si grida takeover, si
# DECLASSA a segnale di routing e si demanda la conferma al deep stage (source/fork).
# Verificato: i veri open-upgrade/open-init del corpus NON espongono proxiableUUID.
_UUPS_PROXIABLE_UUID = 0x52D1902D


def _is_uups_context(ctx: "RuleContext") -> bool:
    """True se il codice analizzato espone proxiableUUID() (firma UUPS/ERC-1822)."""
    return _UUPS_PROXIABLE_UUID in ctx.disasm.functions
# funzioni che EMETTONO token (mint)
MINT_SELECTORS = {
    0x40C10F19: "mint(address,uint256)",
    0xA0712D68: "mint(uint256)",
    0x1249C58B: "mint()",
    0x94BF804D: "mint(uint256,address)",
}
# funzioni che DISTRUGGONO token (burn): se non protette -> distruzione arbitraria
# di saldi altrui o desync della contabilita' di un pool (burn-from-pool, BCE-style)
BURN_SELECTORS = {
    0x42966C68: "burn(uint256)",
    0x9DC29FAC: "burn(address,uint256)",
    0x79CC6790: "burnFrom(address,uint256)",
    0x44DF8E70: "burn()",
}

# --- oracle: da dove il contratto ricava un prezzo ------------------------- #
# fonte SPOT manipolabile via flash-loan (reserve di un pair / quote di un router),
# riconosciuta quando il contratto la CHIAMA (PUSH4 come selettore di call esterna).
_SPOT_ORACLE_CALLS = {
    0x0902F1AC: "getReserves()",
    0xD06CA61F: "getAmountsOut(uint256,address[])",
    0x054D50D4: "getAmountOut(uint256,uint256,uint256)",
}
# mitigazioni visibili: TWAP (cumulativi/observe) o feed esterno con staleness
_TWAP_SELECTORS = {
    0x5909C0D5: "price0CumulativeLast()",
    0x5A3D5493: "price1CumulativeLast()",
    0x883BDBFD: "observe(uint32[])",
    0x252C09D7: "observations(uint256)",
}
_FEED_SELECTORS = {
    0xFEAF968C: "latestRoundData()",
    0x50D25BCD: "latestAnswer()",
}

# --- reentrancy / callback double-mint (SolV-style) ------------------------ #
# funzioni di conio/claim il cui corpo, se fa un callback al destinatario prima di
# aggiornare lo stato, e' rientrabile per coniare/claimare due volte.
MINT_CLAIM_SELECTORS = {
    **MINT_SELECTORS,
    0xA1448194: "safeMint(address,uint256)",
    0x40D097C3: "safeMint(address)",
    0x4E71D92D: "claim()",
    0x379607F5: "claim(uint256)",
}
# hook che il contratto INVOCA sul destinatario (callback a codice non fidato)
_RECEIVER_CALLBACKS = {
    0x150B7A02: "onERC721Received",
    0xF23A6E61: "onERC1155Received",
    0xBC197C81: "onERC1155BatchReceived",
    0x0023DE29: "tokensReceived",  # ERC777
}
_REENTRANCY_ERR = b"\x3e\xe5\xae\xb5"  # OZ v5 ReentrancyGuardReentrantCall()


@dataclass
class RuleContext:
    disasm: Disassembly
    proxy: ProxyInfo | None = None
    eip6780: bool = True
    verified: bool = False
    category: str | None = None
    category_tags: list[str] = field(default_factory=list)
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
    if _is_uups_context(ctx):
        # impl UUPS: il guard e' il modifier OZ `initializer` (controlla un flag di
        # storage, non CALLER) -> declassato a MEDIUM/routing, conferma al deep stage.
        return Signal(
            rule_id="R01_UNPROTECTED_INIT",
            severity=Severity.MEDIUM,
            confidence=0.40,
            title="initialize() senza CALLER ma firma UUPS presente: guard `initializer` "
                  "atteso fuori dal range shallow (declassato, conferma al deep stage)",
            function=hits[0],
            evidence={
                "functions": hits, "writes_storage": True, "reads_caller": False,
                "uups_context": True, "declassed": True,
                "proxy_kind": ctx.proxy.kind if ctx.proxy else None,
            },
        )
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
    if _is_uups_context(ctx):
        # impl UUPS standard: il guard e' `_authorizeUpgrade()`, funzione interna
        # fattorizzata fuori dal range dell'upgrade -> CALLER assente dal corpo e' atteso,
        # non e' prova di upgrade aperto. Declassato a MEDIUM/routing; il deep stage
        # (source/sonda eth_call da mittente casuale) conferma o smentisce.
        return Signal(
            rule_id="R06_UNPROTECTED_UPGRADE",
            severity=Severity.MEDIUM,
            confidence=0.40,
            title="upgrade senza CALLER ma firma UUPS/ERC-1822 presente: guard "
                  "`_authorizeUpgrade` atteso fuori dal range shallow (declassato, "
                  "conferma al deep stage)",
            function=hits[0],
            evidence={"functions": hits, "reads_caller": False,
                      "uups_context": True, "declassed": True},
        )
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


def _block_end(d: Disassembly, start: int) -> int:
    """Fine del basic-block che parte da `start`: il prossimo JUMPDEST, o fine codice."""
    return min((j for j in d.jumpdests if j > start), default=len(d.code))


def _reachable_ranges(
    d: Disassembly, start: int, end: int, *, depth: int = 3, max_blocks: int = 96
) -> list[tuple[int, int]]:
    """Mini call-graph: il corpo [start,end) piu' i blocchi raggiunti da salti interni
    (`PUSH <jumpdest>; JUMP/JUMPI`) entro `depth` hop. Serve a seguire le chiamate a
    funzioni interne (es. il getCash() di un cToken) senza scansionare tutto il bytecode:
    la chiusura e' limitata da `depth` e `max_blocks`, cosi' un vault che NON raggiunge il
    proprio saldo dal rate path (es. sDAI) non viene mai esteso fino a quel punto.
    """
    ranges = [(start, end)]
    seen: set[int] = set()
    frontier = [(start, end, depth)]
    while frontier and len(seen) < max_blocks:
        s, e, dep = frontier.pop()
        if dep <= 0:
            continue
        ops = [o for o in d.ops if s <= o.offset < e]
        for i in range(len(ops) - 1):
            o = ops[i]
            if PUSH1 <= o.op <= PUSH32 and o.data and ops[i + 1].op in (JUMP, JUMPI):
                tgt = int.from_bytes(o.data, "big")
                if tgt in d.jumpdests and tgt not in seen:
                    seen.add(tgt)
                    be = _block_end(d, tgt)
                    ranges.append((tgt, be))
                    frontier.append((tgt, be, dep - 1))
    return ranges


def _reads_own_balance_in(d: Disassembly, start: int, end: int) -> str | None:
    """A partire dal corpo [start,end) (seguendo i salti interni): il codice legge il
    PROPRIO saldo? SELFBALANCE, oppure balanceOf(...) con ADDRESS (self)."""
    for s, e in _reachable_ranges(d, start, end):
        if d.has_op(SELFBALANCE, s, e):
            return "selfbalance"
        has_address = d.has_op(ADDRESS, s, e)
        calls_balanceof = any(
            o.op == PUSH4 and o.data == _BALANCEOF and s <= o.offset < e for o in d.ops
        )
        if has_address and calls_balanceof:
            return "balanceOf(address(this))"
    return None


def _is_vault_like(ctx: RuleContext) -> bool:
    cats = {ctx.category, *(ctx.category_tags or [])}
    if {"erc4626_vault", "lending_ctoken"} & cats:
        return True
    # fallback indipendente dalla classificazione: espone una funzione di tasso/conversione
    return any(sel in RATE_FN_SELECTORS for sel in ctx.disasm.functions)


def r11_donation_manipulable_rate(ctx: RuleContext) -> Signal | None:
    """Vault che derivano il prezzo delle share dal SALDO on-chain
    (balanceOf(address(this)) / SELFBALANCE) sono *inflation-prone*: una donation diretta
    gonfia il tasso di cambio (first-depositor / ERC4626 inflation attack).

    SEGNALE DI ROUTING, non verdetto. La lettura del saldo deve essere raggiungibile dal
    CORPO di una funzione di tasso/conversione (reachability sui salti interni), cosi':
      - scatta su chi deriva il rate dal proprio saldo (es. totalAssets() = balanceOf(self));
      - NON scatta su chi lo deriva da fonte esterna (es. sDAI/sFRAX dal pot DSR) -> niente FP.
    La MITIGAZIONE (virtual-offset/decimalsOffset OZ v5, dead-shares) e' aritmetica e quasi
    invisibile nel bytecode: percio' confidenza media e gate effective_risk che resta
    eligible=False finche' lo stage deep (source/fork) non conferma assenza di mitigazione.

    LIMITE NOTO: la derivazione cross-function dei cToken (Compound/Venus: il saldo e' letto
    in getCashPrior(), raggiunto via jump-table calcolata) non e' ricostruibile col
    jump-following statico -> demandata allo stage source/CFG (vedi ROADMAP). Si evita cosi'
    anche il rumore di flaggare in blocco ogni fork di Compound.
    """
    if not _is_vault_like(ctx):
        return None
    via = None
    hit_fn = None
    rate_fns: list[str] = []
    for sel, name in RATE_FN_SELECTORS.items():
        body = ctx.disasm.functions.get(sel)
        if body is None:
            continue
        rate_fns.append(name)
        found = _reads_own_balance_in(ctx.disasm, body[0], body[1])
        if found and via is None:
            via, hit_fn = found, name
    if via is None:
        return None
    return Signal(
        rule_id="R11_DONATION_MANIPULABLE_RATE",
        severity=Severity.MEDIUM,
        confidence=0.50,
        title="prezzo delle share derivato dal saldo on-chain (pattern inflation-prone): verificare virtual-offset/dead-shares",
        function=hit_fn,
        evidence={
            "category": ctx.category,
            "self_balance_via": via,
            "rate_function": hit_fn,
            "rate_functions": rate_fns,
            "note": "confermare assenza di virtual-offset/dead-shares su source o fork",
        },
    )


def r12_unprotected_burn(ctx: RuleContext) -> Signal | None:
    """burn/burnFrom che scrive storage senza leggere CALLER => distruzione arbitraria
    di token o desync della contabilita' di un pool (burn-from-pool, BCE-style).
    Stesso limite CFG di R10: lo scope e' il range del selettore (il burn con logica
    fattorizzata fuori dal range non viene visto)."""
    hits = [
        BURN_SELECTORS[sel]
        for sel, (start, end) in ctx.disasm.functions.items()
        if sel in BURN_SELECTORS
        and ctx.disasm.has_op(SSTORE, start, end)
        and not ctx.disasm.has_op(CALLER, start, end)
    ]
    if not hits:
        return None
    return Signal(
        rule_id="R12_UNPROTECTED_BURN",
        severity=Severity.HIGH,
        confidence=0.55,
        title="burn senza access control: distruzione arbitraria di token / desync della contabilita'",
        function=hits[0],
        evidence={"functions": hits, "note": "burn-from-pool / accounting desync: confermare su fork chi puo' chiamarlo"},
    )


def _calls_external(d: Disassembly, sel: int) -> bool:
    """Il contratto CHIAMA all'esterno la funzione `sel` (selettore come PUSH4 nel codice)
    e NON la espone a sua volta (quindi non e' lui la fonte, ma un consumer)."""
    if sel in d.functions:
        return False
    data = sel.to_bytes(4, "big")
    return any(o.op == PUSH4 and o.data == data for o in d.ops)


def r13_spot_price_oracle(ctx: RuleContext) -> Signal | None:
    """Il contratto deriva un prezzo da una fonte SPOT on-chain (reserve di un pair,
    quote di un router) senza TWAP ne' feed esterno visibile => manipolabile via
    flash-loan (prestiti sottocollateralizzati). Segnale WATCH: la presenza/efficacia
    della mitigazione va confermata su source/fork."""
    d = ctx.disasm
    spot = [name for sel, name in _SPOT_ORACLE_CALLS.items() if _calls_external(d, sel)]
    if not spot:
        return None
    has_twap = any(sel in d.functions or _calls_external(d, sel) for sel in _TWAP_SELECTORS)
    has_feed = any(_calls_external(d, sel) for sel in _FEED_SELECTORS)
    if has_twap or has_feed:
        return None  # mitigazione visibile: non segnalo
    return Signal(
        rule_id="R13_SPOT_PRICE_ORACLE",
        severity=Severity.MEDIUM,
        confidence=0.45,
        title="prezzo da fonte spot on-chain senza TWAP/feed: manipolabile via flash-loan",
        evidence={
            "category": ctx.category,
            "spot_sources": spot,
            "twap_detected": has_twap,
            "feed_detected": has_feed,
            "note": "confermare assenza di TWAP/heartbeat/deviazione su source o fork",
        },
    )


def _has_reentrancy_guard(d: Disassembly) -> bool:
    """Guard di reentrancy rilevabile: error OZ v5 (PUSH4) o la stringa OZ v4 nel codice."""
    if any(o.op == PUSH4 and o.data == _REENTRANCY_ERR for o in d.ops):
        return True
    return b"ReentrancyGuard" in d.code


def _cei_violation_in(d: Disassembly, start: int, end: int) -> bool:
    """Checks-Effects-Interactions violato: una SSTORE (effetto) DOPO una CALL
    (interazione) nel corpo [start,end). Approssimazione per offset, non per CFG."""
    call_off = next((o.offset for o in d.ops if o.op == CALL and start <= o.offset < end), None)
    if call_off is None:
        return False
    return any(o.op == SSTORE and call_off < o.offset < end for o in d.ops)


def r14_callback_reentrancy_mint(ctx: RuleContext) -> Signal | None:
    """Conio/claim che invoca un callback sul DESTINATARIO (onERC721Received,
    onERC1155Received, tokensReceived) senza reentrancy guard => il destinatario
    puo' rientrare e coniare/claimare due volte (SolV-style double-mint).

    Segnale WATCH: la rientranza effettiva va confermata su fork. Alza la confidence
    se vede anche la violazione CEI (SSTORE dopo CALL) in un corpo di conio.
    """
    d = ctx.disasm
    mint_fns = [MINT_CLAIM_SELECTORS[s] for s in d.functions if s in MINT_CLAIM_SELECTORS]
    if not mint_fns:
        return None
    callbacks = [name for sel, name in _RECEIVER_CALLBACKS.items() if _calls_external(d, sel)]
    if not callbacks:
        return None
    if _has_reentrancy_guard(d):
        return None  # guard presente: non segnalo
    cei = False
    cei_fn = None
    for s in d.functions:
        if s in MINT_CLAIM_SELECTORS:
            b = d.functions[s]
            if _cei_violation_in(d, b[0], b[1]):
                cei, cei_fn = True, MINT_CLAIM_SELECTORS[s]
                break
    return Signal(
        rule_id="R14_CALLBACK_REENTRANCY_MINT",
        severity=Severity.MEDIUM,
        confidence=round(0.45 + (0.10 if cei else 0.0), 2),
        title="callback al destinatario in conio/claim senza reentrancy guard: possibile double-mint",
        function=cei_fn or (mint_fns[0] if mint_fns else None),
        evidence={
            "mint_functions": mint_fns[:5],
            "receiver_callbacks": callbacks,
            "reentrancy_guard": False,
            "cei_violation": cei,
            "cei_function": cei_fn,
            "note": "confermare su fork: rientranza durante il callback per coniare/claimare due volte",
        },
    )


RULES = (
    r01_unprotected_init,
    r03_delegatecall,
    r04_selfdestruct,
    r05_tx_origin,
    r06_unprotected_upgrade,
    r08_unprotected_selfdestruct,
    r10_unprotected_mint,
    r11_donation_manipulable_rate,
    r12_unprotected_burn,
    r13_spot_price_oracle,
    r14_callback_reentrancy_mint,
)


def run_rules(ctx: RuleContext) -> list[Signal]:
    return [s for rule in RULES if (s := rule(ctx)) is not None]
