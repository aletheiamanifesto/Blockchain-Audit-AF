"""Classificatore di contratti per selettori di funzione (componente 1 della Fase 2).

Routing, non verdetto: dire "questo e' un AMM Pair / un ERC4626 / un cToken" permette
poi di applicare i detector mirati giusti (donation su ERC4626, burn-from-pool su AMM,
ecc.). Lavora sull'insieme dei selettori a 4 byte gia' estratti dal disassembler
(`Disassembly.functions`), quindi funziona anche senza source verificato.

Confidenza onesta: ERC20/721/4626/AMM/cToken hanno firme distintive e si riconoscono
bene. Bridge: ora riconosciuto per selettori keccak-verificati delle famiglie canoniche
(OP Stack, Arbitrum, Polygon PoS, CCTP/AMB) con soglia `strong_k` (le ABI sono disgiunte
tra famiglie); resta il limite dei proxy custom non risolti (es. Polygon RootChainManager:
la logica sta nell'impl irraggiungibile dalle slot standard). Stablecoin/token
deflazionistico restano euristiche deboli (la logica sta nel corpo di transfer).
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Selettori caratteristici per classe. Un selettore "strong" da solo e' gia' un forte
# indizio della classe; i "core" contano in proporzione a quanti se ne vedono.
_SIG: dict[str, dict[str, set[int]]] = {
    "erc20": {
        "core": {0xA9059CBB, 0x23B872DD, 0x095EA7B3, 0x70A08231, 0x18160DDD, 0xDD62ED3E},
        "strong": set(),
    },
    "erc721": {
        "core": {0x6352211E, 0x42842E0E, 0xA22CB465, 0x081812FC, 0x70A08231},
        "strong": {0x6352211E, 0xA22CB465},  # ownerOf, setApprovalForAll
    },
    "erc4626_vault": {
        "core": {0x6E553F65, 0x94BF804D, 0xB460AF94, 0xBA087652, 0x01E1D114, 0x38D52E0F, 0xC6E6F592, 0x07A2D13A},
        "strong": {0x01E1D114, 0x38D52E0F},  # totalAssets, asset
    },
    "amm_pair": {
        "core": {0x0902F1AC, 0x022C0D9F, 0x6A627842, 0x89AFCB44, 0xBC25CF77, 0xFFF6CAE9, 0x0DFE1681, 0xD21220A7},
        "strong": {0x0902F1AC, 0xBC25CF77, 0xFFF6CAE9},  # getReserves, skim, sync
    },
    "lending_ctoken": {
        "core": {0xA0712D68, 0xDB006A75, 0xC5EBEAEC, 0x182DF0F5, 0xBD6D894D, 0x6F307DC3},
        "strong": {0x182DF0F5, 0xBD6D894D},  # exchangeRateStored / Current
    },
    "router": {
        # router/multicall-executor standard (Multicall3 / OZ). I router con multicall
        # CUSTOM (es. Relay RelayRouter) non matchano per selettore -> li prende S-R15 sul
        # source. `multicall(bytes[])` da solo NON basta (batching comune, basso rischio):
        # serve un executor di target arbitrari (aggregate3/aggregate3Value/tryAggregate).
        "core": {0x174DEA71, 0x82AD56CB, 0x252DBA42, 0xBCE38BD7, 0xAC9650D8},
        "strong": {0x174DEA71, 0x82AD56CB},  # aggregate3Value / aggregate3
    },
    "bridge": {
        # Selettori keccak-verificati delle famiglie bridge canoniche. Le ABI sono
        # disgiunte tra famiglie (OP Stack != Arbitrum != Polygon), quindi non si usa
        # la coverage del core (penalizzerebbe le famiglie con ABI piccola): si usa
        # `strong_k` -> bastano 2 selettori bridge-UNICI per classificare. I selettori
        # strong non collidono con nessuna altra classe ne' col corpus blue-chip (FP=0).
        "core": {
            # OP Stack StandardBridge / CrossDomainMessenger
            0x58A997F6, 0x838B2520, 0xB1A1A882, 0x9A2AC6D5, 0xA9F9E675, 0x1532EC34,
            0x0166A07A, 0x1635F5FD, 0x87087623, 0x09FC8843, 0xD764AD0B, 0x3DBB202B,
            0xC89701A2, 0x7F46DDB2, 0x3CB747BF, 0x927EDE2D, 0x91C49BF8,
            # Arbitrum L1 gateway
            0xD2CE7D65, 0x2E567B36, 0x4FB1A07B,
            # Polygon PoS RootChainManager
            0xE3DEC8FB, 0x3805550F, 0xE43009A6, 0xEA60C7C4, 0x6E86B770, 0xF9F6A9F0, 0x0C3894BB,
            # AMB / CCTP
            0xAD58BDD1, 0x57ECFD28, 0x69FFA08A,
        },
        "strong": {
            # OP Stack: deposit/finalize/bridge/otherBridge/relayMessage (bridge-unici)
            0x58A997F6, 0x838B2520, 0xB1A1A882, 0x9A2AC6D5, 0xA9F9E675, 0x1532EC34,
            0x0166A07A, 0x1635F5FD, 0x87087623, 0x09FC8843, 0xC89701A2, 0x7F46DDB2,
            0x91C49BF8, 0xD764AD0B,
            # Arbitrum
            0xD2CE7D65, 0x2E567B36, 0x4FB1A07B,
            # Polygon
            0xE3DEC8FB, 0x3805550F,
            # CCTP / AMB
            0x57ECFD28, 0xAD58BDD1,
        },
        "strong_k": 2,  # 2 selettori bridge-unici -> classe bridge (ABI disgiunte)
    },
}

# Marker ortogonali: capability trasversali, non "classi" vere e proprie.
_UPGRADE = {0x3659CFE6, 0x4F1EF286, 0x52D1902D}   # upgradeTo / upgradeToAndCall / proxiableUUID
_OWNABLE = {0x8DA5CB5B}                            # owner()
_ACCESS = {0x91D14854, 0x2F2FF15D}                 # hasRole / grantRole
_MINTABLE = {0x40C10F19, 0xA0712D68, 0x1249C58B}   # mint(address,uint256) / mint(uint256) / mint()

# Priorita' per scegliere la classe primaria quando piu' firme combaciano (una vault e'
# anche un erc20: vince la classe piu' specifica).
_PRIORITY = ["amm_pair", "erc4626_vault", "lending_ctoken", "router", "bridge", "erc721", "erc20"]


@dataclass
class Classification:
    primary: str = "unknown"
    tags: list[str] = field(default_factory=list)
    confidence: float = 0.0
    capabilities: list[str] = field(default_factory=list)
    coverage: dict[str, float] = field(default_factory=dict)


def _coverage(selectors: set[int], sig: dict) -> tuple[float, int]:
    core = sig["core"]
    hit = len(selectors & core)
    cov = hit / len(core) if core else 0.0
    strong_hits = len(selectors & sig["strong"])
    return cov, strong_hits


def classify(selectors: set[int]) -> Classification:
    """Classifica dal set di selettori a 4 byte (int). Vuoto -> unknown."""
    if not selectors:
        return Classification()

    tags: list[str] = []
    coverage: dict[str, float] = {}
    best_conf: dict[str, float] = {}
    for name, sig in _SIG.items():
        cov, strong_hits = _coverage(selectors, sig)
        strong = strong_hits > 0
        coverage[name] = round(cov, 2)
        # una classe e' "taggata" con >=50% dei core, oppure con un marker strong
        # MA solo se accompagnato da una coverage minima: un singolo selettore strong
        # che collide per firma (es. skim(address) su un vault vs un AMM pair) non deve
        # far vincere una classe con core-coverage quasi nulla.
        # `strong_k`: alcune classi (bridge) hanno ABI DISGIUNTE tra famiglie, per cui
        # la coverage del core unico e' fuorviante; li' bastano k selettori strong-unici.
        strong_k = sig.get("strong_k")
        qualifies = (
            cov >= 0.5
            or (strong and cov >= 0.25)
            or (strong_k is not None and strong_hits >= strong_k)
        )
        if qualifies:
            conf = min(0.95, 0.45 + 0.5 * cov + (0.2 if strong else 0.0))
            tags.append(name)
            best_conf[name] = round(conf, 2)

    primary = "unknown"
    for cand in _PRIORITY:
        if cand in tags:
            primary = cand
            break

    caps: list[str] = []
    if selectors & _UPGRADE:
        caps.append("upgradeable")
    if selectors & _OWNABLE:
        caps.append("ownable")
    if selectors & _ACCESS:
        caps.append("access_control")
    if selectors & _MINTABLE:
        caps.append("mintable")

    conf = best_conf.get(primary, 0.0)
    return Classification(primary=primary, tags=tags, confidence=conf,
                          capabilities=caps, coverage=coverage)
