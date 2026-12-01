"""Registro delle chain e famiglie di motore di esecuzione.

Lo scheletro della pipeline resta fisso; cambia solo l'adattatore per famiglia.
Questo registro dice, per ogni chain, a quale famiglia appartiene e quindi quale
adattatore la gestisce. Le chain EVM sono già coperte dall'adattatore esistente
(Foundry/Slither); le altre famiglie sono roadmap (vedi docs/MULTICHAIN.md).

I chain_id e gli endpoint vanno verificati prima dell'uso in produzione: cambiano
e qui sono indicati come riferimento. rpc_env è il nome della variabile d'ambiente
da cui leggere l'RPC.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Family(str, Enum):
    EVM = "evm"        # Ethereum e compatibili: riuso pieno (Foundry/Slither)
    TVM = "tvm"        # Tron: simile a EVM ma toolchain propria
    SVM = "svm"        # Solana: Rust, Sealevel
    MOVE = "move"      # Aptos, Sui: linguaggio Move
    WASM = "wasm"      # NEAR, CosmWasm (Injective): Rust->Wasm


@dataclass(frozen=True)
class Chain:
    key: str
    name: str
    family: Family
    chain_id: int | None          # id EVM dove applicabile
    rpc_env: str                  # variabile d'ambiente per l'RPC
    explorer_api: str | None = None
    supported: bool = False       # True = adattatore disponibile oggi
    notes: str = ""


# Registro. supported=True solo dove l'adattatore esiste già (EVM).
REGISTRY: dict[str, Chain] = {
    # --- EVM: coperte dall'adattatore esistente -------------------------------
    "ethereum": Chain("ethereum", "Ethereum", Family.EVM, 1, "RPC_URL_MAINNET",
                      "https://api.etherscan.io/v2/api", True),
    "sepolia": Chain("sepolia", "Ethereum Sepolia", Family.EVM, 11155111, "RPC_URL_SEPOLIA",
                     "https://api.etherscan.io/v2/api", True),
    "bsc": Chain("bsc", "BNB Chain", Family.EVM, 56, "RPC_URL_BSC",
                 "https://api.etherscan.io/v2/api", True,
                 "EVM pieno; molta attività memecoin."),
    "base": Chain("base", "Base", Family.EVM, 8453, "RPC_URL_BASE",
                  "https://api.etherscan.io/v2/api", True, "L2 di Coinbase, EVM."),
    "arbitrum": Chain("arbitrum", "Arbitrum One", Family.EVM, 42161, "RPC_URL_ARBITRUM",
                      "https://api.etherscan.io/v2/api", True),
    "optimism": Chain("optimism", "OP Mainnet", Family.EVM, 10, "RPC_URL_OPTIMISM",
                      "https://api.etherscan.io/v2/api", True),
    "polygon": Chain("polygon", "Polygon PoS", Family.EVM, 137, "RPC_URL_POLYGON",
                     "https://api.etherscan.io/v2/api", True),
    "avalanche": Chain("avalanche", "Avalanche C-Chain", Family.EVM, 43114, "RPC_URL_AVALANCHE",
                       "https://api.etherscan.io/v2/api", True, "C-Chain è EVM."),
    "shardeum": Chain("shardeum", "Shardeum", Family.EVM, None, "RPC_URL_SHARDEUM",
                      None, True, "EVM-compatibile; verificare chain_id/rete."),

    # --- TVM: Tron (parziale, roadmap) ---------------------------------------
    "tron": Chain("tron", "Tron", Family.TVM, None, "RPC_URL_TRON", None, False,
                  "TVM simile a EVM ma indirizzi base58, 'energy' al posto del gas; "
                  "toolchain propria (TronBox). Fork Foundry non applicabile."),

    # --- SVM: Solana (roadmap, motore nuovo) ----------------------------------
    "solana": Chain("solana", "Solana", Family.SVM, None, "RPC_URL_SOLANA", None, False,
                    "Programmi in Rust su Sealevel; modello ad account. "
                    "Vulnerabilità proprie (signer/owner check, PDA, CPI). Tool: Anchor, Trident."),

    # --- MOVE: Aptos, Sui (roadmap, motore nuovo) -----------------------------
    "aptos": Chain("aptos", "Aptos", Family.MOVE, None, "RPC_URL_APTOS", None, False,
                   "Linguaggio Move; sicurezza 'di nascita' sui tipi risorsa. Move Prover."),
    "sui": Chain("sui", "Sui", Family.MOVE, None, "RPC_URL_SUI", None, False,
                 "Move con modello a oggetti diverso da Aptos."),

    # --- WASM: NEAR, Injective CosmWasm (roadmap, motore nuovo) ----------------
    "near": Chain("near", "NEAR Protocol", Family.WASM, None, "RPC_URL_NEAR", None, False,
                  "Contratti Rust->Wasm su NEAR VM; costi ridotti."),
    "injective": Chain("injective", "Injective", Family.WASM, None, "RPC_URL_INJECTIVE", None, False,
                       "Doppio strato: EVM (inEVM, riusabile) + CosmWasm (Rust/Wasm, nuovo)."),
}


def get_chain(key: str) -> Chain | None:
    return REGISTRY.get(key.lower())


def chains_by_family(family: Family) -> list[Chain]:
    return [c for c in REGISTRY.values() if c.family == family]


def supported_chains() -> list[Chain]:
    """Chain gestibili oggi (adattatore disponibile)."""
    return [c for c in REGISTRY.values() if c.supported]
