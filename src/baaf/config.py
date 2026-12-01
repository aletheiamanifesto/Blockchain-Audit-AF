"""Configurazione caricata da variabili d'ambiente (.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

load_dotenv()

# Endpoint API Etherscan-like per chain. Sourcify è usato come fallback.
EXPLORER_API = {
    "mainnet": "https://api.etherscan.io/api",
    "sepolia": "https://api-sepolia.etherscan.io/api",
}

RPC_ENV = {
    "mainnet": "RPC_URL_MAINNET",
    "sepolia": "RPC_URL_SEPOLIA",
}


@dataclass
class Config:
    anthropic_api_key: str = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY", ""))
    model: str = field(default_factory=lambda: os.getenv("BAAF_MODEL", "claude-opus-4-8"))
    etherscan_api_key: str = field(default_factory=lambda: os.getenv("ETHERSCAN_API_KEY", ""))
    max_poc_attempts: int = field(
        default_factory=lambda: int(os.getenv("BAAF_MAX_POC_ATTEMPTS", "4"))
    )
    fork_block: str = field(default_factory=lambda: os.getenv("BAAF_FORK_BLOCK", ""))
    # Budget del fuzzing / invariant testing (stopping criteria)
    fuzz_runs: int = field(default_factory=lambda: int(os.getenv("BAAF_FUZZ_RUNS", "256")))
    invariant_runs: int = field(
        default_factory=lambda: int(os.getenv("BAAF_INVARIANT_RUNS", "256"))
    )
    invariant_depth: int = field(
        default_factory=lambda: int(os.getenv("BAAF_INVARIANT_DEPTH", "128"))
    )

    def rpc_url(self, chain: str) -> str:
        return os.getenv(RPC_ENV.get(chain, ""), "")

    def require_llm(self) -> None:
        if not self.anthropic_api_key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY mancante. Imposta .env oppure usa --static-only."
            )


CONFIG = Config()
