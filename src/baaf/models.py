"""Modelli dati condivisi fra i moduli della pipeline."""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ContractSource(BaseModel):
    """Sorgente di un contratto, da file locale o da explorer."""

    name: str
    address: str | None = None
    chain: str | None = None
    # "verified" = sorgente pubblicato; "bytecode" = ricostruito dal bytecode (percorso B)
    source_kind: str = "verified"
    # mappa path -> contenuto; un file locale è {name: code}
    files: dict[str, str]

    def merged(self) -> str:
        return "\n\n".join(f"// === {p} ===\n{c}" for p, c in self.files.items())


class StaticHint(BaseModel):
    """Segnalazione grezza dall'analisi statica (es. Slither)."""

    detector: str
    severity: Severity
    description: str
    location: str = ""


class Hypothesis(BaseModel):
    """Ipotesi di vulnerabilità prodotta dall'agente di triage."""

    vuln_type: str = Field(description="es. reentrancy, access-control, oracle-manipulation")
    severity: Severity
    function: str = ""
    line: int | None = None
    rationale: str = ""
    preconditions: list[str] = Field(default_factory=list)
    attack_sketch: str = Field(default="", description="passi dell'attacco in linguaggio naturale")


class PoCResult(BaseModel):
    """Esito del loop di generazione del PoC."""

    hypothesis: Hypothesis
    confirmed: bool
    attempts: int
    poc_code: str = ""
    forge_output: str = ""
    reject_reason: str = ""


class Finding(BaseModel):
    """Finding finale, confermato dal verifier."""

    hypothesis: Hypothesis
    poc_code: str
    forge_output: str
