"""Stima del valore custodito da un contratto (snapshot di saldi on-chain).

Idea: il "valore in gioco" di un contratto e' quanto detiene davvero, letto dalla
chain a un blocco preciso. Due componenti:

  - stablecoin (USDC/USDT/DAI...): valgono ~1 USD -> danno un **floor in dollari
    deterministico** (nessun feed di prezzo serve);
  - nativo (ETH/BNB/MATIC) e token volatili (WETH, ecc.): li leggiamo come
    **quantita' esatta**, ma per convertirli in USD servirebbe un prezzo -> quello
    NON e' deterministico, quindi lo registriamo come asset senza USD.

Percio' `usd_estimate` = somma degli stablecoin (deterministico). La confidence dice
quanto e' solido: HIGH se abbiamo misurato dollari veri (stable), LOW se c'e' solo
valore non prezzato (nativo/token), NONE se il contratto e' vuoto.

Tutte le letture sono a un blocco fissato: stesso indirizzo + stesso blocco =>
stesso risultato, sempre (vedi test).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scout.chains.evm import EvmChain
from scout.contract.schema import Asset, Confidence, Tvl

# gli URL RPC contengono la chiave API: NON devono mai finire in un campo persistito
# (reason va su jsonl/artefatti). Redigiamo qualunque URL dal messaggio d'errore.
_URL_RE = re.compile(r"https?://\S+")


def _safe_err(exc: Exception) -> str:
    return _URL_RE.sub("<rpc>", str(exc))[:100]


@dataclass(frozen=True)
class Token:
    address: str
    symbol: str
    decimals: int
    stable: bool  # True => ~1 USD


# Registro minimale per chain_id. stable=True -> contribuisce all'USD deterministico.
# (indirizzi mainnet verificati; i wrapped sono 'non stable' perche' volatili)
TOKENS: dict[int, list[Token]] = {
    1: [  # ethereum
        Token("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6, True),
        Token("0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", 6, True),
        Token("0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", 18, True),
        Token("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "WETH", 18, False),
    ],
    8453: [  # base
        Token("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC", 6, True),
        Token("0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb", "DAI", 18, True),
        Token("0x4200000000000000000000000000000000000006", "WETH", 18, False),
    ],
    56: [  # bsc
        Token("0x55d398326f99059fF775485246999027B3197955", "USDT", 18, True),
        Token("0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", "USDC", 18, True),
        Token("0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", "WBNB", 18, False),
    ],
    42161: [  # arbitrum
        Token("0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "USDC", 6, True),
        Token("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", "USDT", 6, True),
        Token("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", "WETH", 18, False),
    ],
    10: [  # optimism
        Token("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "USDC", 6, True),
        Token("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", "USDT", 6, True),
        Token("0x4200000000000000000000000000000000000006", "WETH", 18, False),
    ],
    137: [  # polygon
        Token("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "USDC", 6, True),
        Token("0xc2132D05D31c914a87C6611C10748AEb04B58e8F", "USDT", 6, True),
        Token("0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619", "WETH", 18, False),
    ],
}

_BALANCE_OF = "0x70a08231"    # balanceOf(address)
_TOTAL_SUPPLY = "0x18160ddd"  # totalSupply() -> segnale di "e' un token misurabile"


def _to_units(raw: int, decimals: int) -> float:
    return raw / (10 ** decimals)


def _block_tag(block: int | None) -> str:
    return "latest" if block is None else hex(block)


# cache per (chain_id, address, block): lo stesso indirizzo in piu' regole/finding non
# deve generare piu' giri RPC. Deterministico: (id,addr,block) -> stesso Tvl.
_CACHE: dict[tuple[int, str, int | None], Tvl] = {}


def _clear_cache() -> None:
    _CACHE.clear()


async def estimate_tvl(chain: EvmChain, address: str, block: int | None = None) -> Tvl:
    """Snapshot deterministico del valore custodito da `address` al blocco dato.

    usd_estimate = somma degli stablecoin (floor in USD, deterministico).
    Il nativo e i token volatili finiscono in `assets` come quantita' (usd=None).

    known distingue "misurato" da "non misurabile/non richiesto":
      - RPC giu'                             -> known=False + reason (mai 0.0 silenzioso)
      - non espone totalSupply()/balanceOf() e non detiene saldi noti -> known=False + reason
      - altrimenti                           -> known=True, method=balance_snapshot
    Una sola chiamata per (chain, address, block): il resto viene dalla cache.
    """
    key = (chain.cfg.id, address.lower(), block)
    cached = _CACHE.get(key)
    if cached is not None:
        return cached

    tag = _block_tag(block)
    tokens = TOKENS.get(chain.cfg.id, [])
    data = address[2:].lower().rjust(64, "0")

    # totalSupply() del contratto stesso (misurabilita'), poi nativo + saldi stablecoin.
    calls: list[tuple[str, list]] = [
        ("eth_call", [{"to": address, "data": _TOTAL_SUPPLY}, tag]),
        ("eth_getBalance", [address, tag]),
    ]
    for t in tokens:
        calls.append(("eth_call", [{"to": t.address, "data": _BALANCE_OF + data}, tag]))

    try:
        res = await chain.rpc.batch(calls)
    except Exception as exc:  # noqa: BLE001 - RPC giu': NON misurato, non "zero"
        tvl = Tvl(usd_estimate=0.0, known=False,
                  reason=f"RPC non raggiungibile ({_safe_err(exc)}): TVL non misurato",
                  confidence=Confidence.NONE, method="none")
        _CACHE[key] = tvl
        return tvl

    def _int(x) -> int:
        try:
            return int(x, 16) if isinstance(x, str) and x not in ("", "0x") else 0
        except ValueError:
            return 0

    total_supply_raw = res[0]
    exposes_supply = isinstance(total_supply_raw, str) and total_supply_raw not in ("", "0x")

    assets: list[Asset] = []
    usd = 0.0
    has_value = False

    native_wei = _int(res[1])
    if native_wei > 0:
        has_value = True
        assets.append(Asset(token="native", symbol=None, amount=str(native_wei), usd=None))

    for t, raw in zip(tokens, res[2:]):
        bal = _int(raw)
        if bal <= 0:
            continue
        has_value = True
        amount = _to_units(bal, t.decimals)
        if t.stable:
            usd += amount
            assets.append(Asset(token=t.address, symbol=t.symbol, amount=str(bal), usd=round(amount, 2)))
        else:
            assets.append(Asset(token=t.address, symbol=t.symbol, amount=str(bal), usd=None))

    # non e' un token (niente totalSupply) e non detiene nulla di noto: non misurabile.
    if not exposes_supply and not has_value:
        tvl = Tvl(usd_estimate=0.0, known=False,
                  reason="il contratto non espone totalSupply()/balanceOf() e non detiene "
                         "saldi noti al blocco: non misurabile come token/custodia",
                  confidence=Confidence.NONE, method="none")
        _CACHE[key] = tvl
        return tvl

    if usd > 0:
        confidence = Confidence.HIGH          # dollari veri misurati
    elif has_value:
        confidence = Confidence.LOW           # valore non prezzato (nativo/token)
    else:
        confidence = Confidence.NONE          # token misurabile ma vuoto (zero MISURATO)

    tvl = Tvl(
        usd_estimate=round(usd, 2),
        known=True,                 # misurato con balance_snapshot (anche se risulta 0$)
        reason=None,
        confidence=confidence,
        method="balance_snapshot",
        assets=assets,
    )
    _CACHE[key] = tvl
    return tvl
