"""Invariant generator (componente 2e): da una CLASSE di contratto produce gli
invarianti che il protocollo DEVE rispettare e la ricetta per verificarli su fork.

E' un *generatore*, non un prover: emette la checklist + la spec dell'harness che lo
stage deep (anvil/forge) eseguira'. Ogni invariante e' legato (a) alla classe che lo
rende rilevante e (b) ai rule_id del fast-path di cui costituisce la CONFERMA dinamica
(es. R11 donation -> INV-4626-SHARE-PRICE-MONOTONE). Cosi' quando una regola scatta,
il deep stage sa quale invariante istanziare per primo e con quale PoC.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scout.fastpath.classify import Classification


@dataclass
class Invariant:
    id: str
    name: str
    applies_to: str              # classe/capability bersaglio
    expression: str              # l'invariante in chiaro
    violated_severity: str       # gravita' se violato
    confirms: list[str]          # rule_id del fast-path che questo invariante conferma
    harness: str                 # ricetta del PoC su fork (pseudo-passi deterministici)

    def as_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "applies_to": self.applies_to,
            "expression": self.expression, "violated_severity": self.violated_severity,
            "confirms": self.confirms, "harness": self.harness,
        }


# Template per classe. `confirms` crea il ponte regola->invariante->PoC.
_BY_CLASS: dict[str, list[Invariant]] = {
    "erc4626_vault": [
        Invariant(
            "INV-4626-SHARE-PRICE-MONOTONE", "prezzo delle share non manipolabile via donation",
            "erc4626_vault",
            "convertToAssets(1e18) non deve crescere per effetto di un trasferimento diretto "
            "(donation) al vault: il rate dipende dalle share, non dal saldo grezzo",
            "high", ["R11_DONATION_MANIPULABLE_RATE"],
            "fork: deposita 1 wei (mint 1 share); dona X asset al vault; depositante vittima "
            "deposita Y; verifica che le share della vittima > 0 e il suo redeem ~= Y. Rotto se "
            "la vittima riceve 0 share (first-depositor inflation).",
        ),
        Invariant(
            "INV-4626-TOTALASSETS-BACKED", "totalAssets coperto dal sottostante",
            "erc4626_vault",
            "totalAssets() <= valore effettivamente riscattabile dal sottostante (no over-reporting)",
            "medium", ["R11_DONATION_MANIPULABLE_RATE"],
            "fork: confronta totalAssets() con la somma redimibile dalle posizioni; deve non superarla.",
        ),
        Invariant(
            "INV-4626-ROUNDING-TO-VAULT", "arrotondamenti a favore del vault",
            "erc4626_vault",
            "convertToShares/convertToAssets arrotondano sempre a sfavore dell'utente (mai share gratis)",
            "medium", [],
            "fork: deposit+withdraw ripetuti di importi minimi; il saldo del vault non deve calare.",
        ),
    ],
    "lending_ctoken": [
        Invariant(
            "INV-CTOKEN-RATE-MONOTONE", "exchange rate non manipolabile via donation",
            "lending_ctoken",
            "exchangeRateStored non deve saltare per un trasferimento diretto di cash al mercato "
            "(solo accrual d'interessi)",
            "high", ["R11_DONATION_MANIPULABLE_RATE"],
            "fork: snapshot rate; dona cash al cToken; richiama exchangeRateCurrent; il delta deve "
            "corrispondere all'accrual, non alla donation.",
        ),
    ],
    "amm_pair": [
        Invariant(
            "INV-AMM-K-NONDECREASING", "prodotto delle riserve non cala",
            "amm_pair",
            "dopo uno swap, x*y (al netto della fee) non deve diminuire",
            "high", [],
            "fork: swap avanti/indietro; k_post >= k_pre. Rotto => prezzo drenabile.",
        ),
        Invariant(
            "INV-AMM-RESERVES-LE-BALANCE", "riserve coerenti coi saldi reali",
            "amm_pair",
            "getReserves() <= balanceOf(token) del pair (nessun desync sfruttabile via skim/sync)",
            "high", ["R12_UNPROTECTED_BURN"],
            "fork: confronta reserves e balance dopo burn/skim/sync; reserves non devono superare i saldi.",
        ),
    ],
    "erc721": [
        Invariant(
            "INV-721-NO-REENTRANT-MINT", "conio non rientrante", "erc721",
            "il callback onERC721Received/onERC1155Received durante safeMint non deve poter "
            "rientrare e coniare/claimare di nuovo (checks-effects-interactions + guard)",
            "high", ["R14_CALLBACK_REENTRANCY_MINT"],
            "fork: receiver malevolo che nel callback richiama safeMint/claim; deve revert o "
            "comunque non coniare due volte. Rotto => double-mint (SolV-style).",
        ),
    ],
    "erc20": [
        Invariant(
            "INV-ERC20-SUPPLY-CONSERVED", "supply conservata",
            "erc20",
            "sum(balanceOf) == totalSupply in ogni momento; mint/burn solo da ruoli autorizzati",
            "high", ["R10_UNPROTECTED_MINT", "R12_UNPROTECTED_BURN"],
            "fork: chiama mint/burn da un EOA casuale; deve revert. Se passa, totalSupply cambia "
            "senza autorizzazione => rotto.",
        ),
    ],
    "router": [
        Invariant(
            "INV-ROUTER-NO-STANDING-FUNDS", "il router non trattiene valore sfruttabile",
            "router",
            "approvazioni e saldi residui nel router non devono poter essere drenati da call "
            "costruite: a fine tx il router non trattiene fondi e non si appoggia ad approvazioni "
            "permanenti degli utenti",
            "high", ["R15_ARBITRARY_EXTERNAL_CALL", "R16_ALLOWANCE_SWEEP"],
            "fork: lascia un'approvazione/un saldo residuo sul router; un attaccante costruisce "
            "una call (target+calldata arbitrari) che fa transferFrom/trasferisce quel residuo; "
            "deve fallire o non drenare nulla.",
        ),
        Invariant(
            "INV-ROUTER-TARGET-ALLOWLISTED", "target della call governati",
            "router",
            "i target delle call di basso livello sono ristretti (allowlist), non solo una denylist "
            "aggirabile; nessuna call verso token/contratti che detengono approvazioni di terzi",
            "medium", ["R15_ARBITRARY_EXTERNAL_CALL"],
            "statico/fork: verifica che esista un controllo di allowlist sul target; una denylist "
            "parziale (es. solo un hook registry) non basta.",
        ),
    ],
    "bridge": [
        Invariant(
            "INV-BRIDGE-MINT-BACKED", "conio coperto dal lock",
            "bridge",
            "i token coniati sul lato destinazione <= quelli bloccati/bruciati sul lato origine "
            "(verifica messaggi sound)",
            "critical", [],
            "fork/cross-domain: conia senza un messaggio valido di lock; deve revert.",
        ),
    ],
}

# Invarianti da CAPABILITY (ortogonali alla classe).
_BY_CAPABILITY: dict[str, Invariant] = {
    "upgradeable": Invariant(
        "INV-UPGRADE-GATED", "upgrade autorizzato", "upgradeable",
        "upgradeTo/upgradeToAndCall eseguibili solo dall'admin/timelock",
        "critical", ["R06_UNPROTECTED_UPGRADE", "R01_UNPROTECTED_INIT"],
        "eth_call upgradeToAndCall(impl,0x) da mittente casuale: deve revert (sonda read-only); "
        "poi fork per confermare la sostituzione del codice se non reverte.",
    ),
    "mintable": Invariant(
        "INV-MINT-GATED", "mint autorizzato", "mintable",
        "mint eseguibile solo da ruoli autorizzati",
        "high", ["R10_UNPROTECTED_MINT"],
        "fork: mint da EOA casuale deve revert.",
    ),
}


def invariants_for(
    classification: Classification | str, capabilities: list[str] | None = None
) -> list[Invariant]:
    """Genera gli invarianti rilevanti per la classe + capability del contratto."""
    if isinstance(classification, Classification):
        primary = classification.primary
        tags = classification.tags
        caps = capabilities if capabilities is not None else classification.capabilities
    else:
        primary = classification
        tags = [classification]
        caps = capabilities or []

    out: list[Invariant] = []
    seen: set[str] = set()
    for cls in [primary, *tags]:
        for inv in _BY_CLASS.get(cls, []):
            if inv.id not in seen:
                out.append(inv)
                seen.add(inv.id)
    for cap in caps:
        inv = _BY_CAPABILITY.get(cap)
        if inv and inv.id not in seen:
            out.append(inv)
            seen.add(inv.id)
    return out


def invariants_confirming(rule_id: str) -> list[Invariant]:
    """Gli invarianti che costituiscono la conferma dinamica di una regola fast-path."""
    out: list[Invariant] = []
    for inv in [*sum(_BY_CLASS.values(), []), *_BY_CAPABILITY.values()]:
        if rule_id in inv.confirms and inv.id not in {o.id for o in out}:
            out.append(inv)
    return out
