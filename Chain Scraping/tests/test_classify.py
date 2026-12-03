"""Classificatore per selettori: riconosce le classi che i detector Fase 2 prendono di mira."""

from __future__ import annotations

from scout.fastpath.classify import classify

ERC20 = {0xA9059CBB, 0x23B872DD, 0x095EA7B3, 0x70A08231, 0x18160DDD, 0xDD62ED3E}
AMM = {0x0902F1AC, 0x022C0D9F, 0x6A627842, 0x89AFCB44, 0xBC25CF77, 0xFFF6CAE9, 0x0DFE1681, 0xD21220A7}
VAULT = {0x6E553F65, 0x94BF804D, 0xB460AF94, 0xBA087652, 0x01E1D114, 0x38D52E0F, 0xC6E6F592, 0x07A2D13A}
CTOKEN = {0xA0712D68, 0xDB006A75, 0xC5EBEAEC, 0x182DF0F5, 0xBD6D894D, 0x6F307DC3}
# selettori bridge keccak-verificati (vedi scout/fastpath/classify.py)
OP_BRIDGE = {0x58A997F6, 0xA9F9E675, 0x0166A07A, 0x87087623, 0x09FC8843, 0xC89701A2, 0x3CB747BF}
ARB_GATEWAY = {0xD2CE7D65, 0x2E567B36}  # outboundTransfer + finalizeInboundTransfer
POLYGON = {0xE3DEC8FB, 0x3805550F}      # depositFor + exit(bytes)


def test_empty_is_unknown():
    c = classify(set())
    assert c.primary == "unknown" and c.confidence == 0.0


def test_plain_erc20():
    c = classify(ERC20)
    assert c.primary == "erc20"
    assert "erc20" in c.tags


def test_amm_pair_wins_over_erc20():
    # un pair espone anche transfer/balanceOf: deve vincere la classe piu' specifica
    c = classify(AMM | {0xA9059CBB, 0x70A08231, 0x18160DDD})
    assert c.primary == "amm_pair"
    assert c.confidence >= 0.7


def test_erc4626_vault():
    c = classify(VAULT | ERC20)
    assert c.primary == "erc4626_vault"
    assert "erc20" in c.tags  # e' anche un token


def test_lending_ctoken():
    c = classify(CTOKEN)
    assert c.primary == "lending_ctoken"


def test_capabilities_detected():
    # ERC20 mintabile, ownable e upgradeable (UUPS)
    c = classify(ERC20 | {0x40C10F19, 0x8DA5CB5B, 0x4F1EF286, 0x52D1902D})
    assert set(c.capabilities) >= {"mintable", "ownable", "upgradeable"}


def test_single_strong_collision_does_not_hijack_class():
    # MetaMorpho espone skim(address)=0xBC25CF77 (marker "strong" di amm_pair) ma e' un
    # vault completo: un singolo strong che collide per firma non deve vincere su una
    # classe con coverage piena. Regressione: steakUSDC/gtUSDC venivano letti come amm_pair.
    c = classify(VAULT | ERC20 | {0xBC25CF77})
    assert c.primary == "erc4626_vault"
    assert "amm_pair" not in c.tags


# --- bridge (famiglie disgiunte, strong_k=2) ------------------------------- #

def test_bridge_op_stack():
    # OP Stack StandardBridge (Optimism/Base/...): molti selettori bridge-unici
    c = classify(OP_BRIDGE)
    assert c.primary == "bridge" and "bridge" in c.tags


def test_bridge_arbitrum_two_strong():
    # Arbitrum L1 gateway: bastano i 2 selettori strong (outboundTransfer + finalize)
    c = classify(ARB_GATEWAY)
    assert c.primary == "bridge"


def test_bridge_polygon_two_strong():
    c = classify(POLYGON)
    assert c.primary == "bridge"


def test_single_bridge_selector_not_enough():
    # un solo selettore bridge-unico (strong_k=2) non basta: niente classe bridge
    c = classify({0x58A997F6})
    assert c.primary != "bridge" and "bridge" not in c.tags


def test_bridge_does_not_fire_on_erc20():
    # un token normale non deve mai essere letto come bridge
    c = classify(ERC20)
    assert "bridge" not in c.tags


# --- router / multicall-executor ------------------------------------------- #

def test_router_multicall3():
    # aggregate + aggregate3 + aggregate3Value + tryAggregate -> router
    c = classify({0x252DBA42, 0x82AD56CB, 0x174DEA71, 0xBCE38BD7})
    assert c.primary == "router" and "router" in c.tags


def test_plain_multicall_not_router():
    # multicall(bytes[]) da solo (batching comune) non deve bastare
    c = classify({0xAC9650D8} | ERC20)
    assert "router" not in c.tags
