"""Il contratto di integrazione scout <-> bot whitehat.

Questo modulo e' volutamente senza dipendenze interne: solo pydantic.
Il bot whitehat puo' importarlo senza trascinarsi dietro aiohttp/redis/sqlalchemy.

Regole:
  - additivo dentro la stessa major (si aggiungono campi, non si rinominano)
  - il consumer ignora i campi sconosciuti (extra="ignore")
  - finding_id e' derivato e stabile; event_id identifica la consegna
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "scout.finding.v1"
RULE_SET_VERSION = "2026.12.1"


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Stage(str, Enum):
    FAST = "fast"
    DEEP = "deep"
    RESCORE = "rescore"


class Bucket(str, Enum):
    NOISE = "noise"
    WATCH = "watch"
    DEEP = "deep"
    ALERT = "alert"


class Finality(str, Enum):
    HEAD = "head"
    CONFIRMED = "confirmed"
    ORPHANED = "orphaned"


class Confidence(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ChainRef(_Base):
    id: int
    name: str
    block: int
    block_hash: str
    finality: Finality = Finality.HEAD


class ProxyInfo(_Base):
    kind: Literal[
        "eip1167", "eip1967", "eip1967_beacon", "eip1822", "eip2535", "clone_with_args", "unknown"
    ]
    implementation: str | None = None
    admin: str | None = None
    upgradeable_by: str | None = None


class ContractRef(_Base):
    address: str
    deployer: str | None = None
    factory: str | None = None
    tx_hash: str | None = None
    code_hash: str
    code_hash_skeleton: str
    size_bytes: int
    compiler: str | None = None
    verified: bool = False
    proxy: ProxyInfo | None = None
    delegation: str | None = None
    """EIP-7702: se valorizzato, questo conto e' una DELEGA e i segnali/capability
    sono dedotti dal codice dell'implementazione puntata (questo indirizzo)."""


class Signal(_Base):
    rule_id: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    function: str | None = None
    selector: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class Asset(_Base):
    token: str
    symbol: str | None = None
    amount: str
    usd: float | None = None


class Tvl(_Base):
    usd_estimate: float
    confidence: Confidence = Confidence.NONE
    method: Literal[
        "receipt_transfers+multicall", "pair_reserves", "balance_snapshot", "none"
    ] = "none"
    assets: list[Asset] = Field(default_factory=list)


class ScoreComponent(_Base):
    name: str
    value: float
    note: str = ""


class Score(_Base):
    value: float = Field(ge=0.0, le=100.0)
    bucket: Bucket
    rule_set_version: str = RULE_SET_VERSION
    components: list[ScoreComponent] = Field(default_factory=list)


class DedupInfo(_Base):
    family_key: str
    first_of_family: bool = True
    occurrences: int = 1


class DeepResult(_Base):
    status: Literal["ok", "timeout", "no_source", "error"]
    source_available: bool = False
    tool_findings: list[dict[str, Any]] = Field(default_factory=list)
    max_extractable_usd: float | None = None
    exploit_calldata: str | None = None
    fork_block: int | None = None
    storage_layout: dict[str, Any] | None = None


class Links(_Base):
    explorer: str | None = None
    source: str | None = None


class Finding(_Base):
    schema_: str = Field(default=SCHEMA_VERSION, alias="schema")
    event_id: str
    finding_id: str
    revision: int = 1
    stage: Stage
    emitted_at: datetime
    chain: ChainRef
    contract: ContractRef
    signals: list[Signal] = Field(default_factory=list)
    tvl: Tvl
    score: Score
    dedup: DedupInfo
    deep: DeepResult | None = None
    links: Links = Field(default_factory=Links)


class Feedback(_Base):
    """POST /findings/{id}/feedback - chiude il loop di calibrazione."""

    finding_id: str
    decision: Literal["rescued", "ignored", "false_positive", "missed", "duplicate"]
    outcome: str | None = None
    notes: str | None = None
    reported_at: datetime | None = None
