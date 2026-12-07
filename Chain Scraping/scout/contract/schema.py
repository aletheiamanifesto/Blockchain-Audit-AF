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

SCHEMA_VERSION = "scout.finding.v1.3"  # v1.3: capability a livello finding + tvl.reason + confirm.probe (additivi)
# v1.2: capability + function_source + tvl.known (additivi)
# v1.1: aggiunto effective_risk (additivo, nullable)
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
    category: str | None = None
    """Classe dedotta dai selettori (erc20/amm_pair/erc4626_vault/lending_ctoken/...),
    per il routing ai detector mirati. None se non riconosciuta."""
    category_tags: list[str] = Field(default_factory=list)
    proxy: ProxyInfo | None = None
    delegation: str | None = None
    """EIP-7702: se valorizzato, questo conto e' una DELEGA e i segnali/capability
    sono dedotti dal codice dell'implementazione puntata (questo indirizzo)."""


# --------------------------------------------------------------------------- #
# capability: la DESCRIZIONE dell'effetto della funzione trovata, non la sua
# esecuzione. Dice cosa fa (effect), da dove arriva l'autorizzazione (source), se
# e' protetta (guard), la natura temporale (time_class), e se e' stata confermata.
# Enum CHIUSI. Nessuna calldata, nessun destinatario, nessuna stima di profitto:
# e' tassonomia di vulnerabilita' (lato audit), non una ricetta d'attacco.
# --------------------------------------------------------------------------- #
class CapEffect(_Base):
    kind: Literal["pull", "mint", "burn", "upgrade", "selfdestruct", "arbitrary_call"]
    target: str | None = None    # indirizzo bersaglio se STATICAMENTE noto, altrimenti null
    amount: str | None = None    # importo solo se LETTO on-chain; mai stimato -> di norma null


class CapSource(_Base):
    kind: Literal["hole", "operator", "const", "expr"]
    detail: str | None = None


class CapGuard(_Base):
    # mai "proven" per default: queste regole scattano sull'ASSENZA di guardia
    status: Literal["none", "weak", "proven"]
    evidence: str | None = None


class CapConfirm(_Base):
    # offline (ABI dal bytecode) resta "unconfirmed". La sonda eth_call (read-only, da un
    # EOA senza ruoli) puo' promuoverlo: refuted se una guardia di auth blocca, confirmed
    # se nessuna guardia rifiuta il chiamante. La conferma PIENA (exploit) resta il PoC su fork.
    status: Literal["unconfirmed", "confirmed", "refuted"]
    detail: str | None = None
    probe: dict | None = None
    """Record della sonda on-chain quando presente: {from, calldata, block, result|revert}.
    read-only: nessuna transazione, nessun gas, nessuna chiave. null se non sondato."""


class CapEntry(_Base):
    selector: str                 # 0x + 8 hex, dal dispatcher (certo)
    signature: str | None = None  # nome(tipi) se noto, altrimenti selector(tipi)
    mutability: str | None = None  # payable|view|nonpayable|pure|unknown (da evmole)
    args: list[str] = Field(default_factory=list)  # TIPI degli argomenti, non valori


class Capability(_Base):
    rule_id: str
    effect: CapEffect
    source: CapSource
    guard: CapGuard
    time_class: Literal["race", "persistent", "camp"]
    confirm: CapConfirm
    entry: CapEntry


class Signal(_Base):
    rule_id: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    function: str | None = None
    selector: str | None = None
    function_source: Literal["heuristic", "evmole"] | None = None
    """Provenienza di `function`: 'heuristic' = nome dedotto da tabella selettori del
    fast path; 'evmole' = selettore CONFERMATO nell'ABI dal bytecode. La calldata si
    costruisce solo da un selettore 'evmole', mai da un nome 'heuristic'."""
    capability: Capability | None = None
    """Descrizione dell'effetto, popolata dal deep stage quando l'ABI c'e'. null se la
    regola non ha template o se l'ABI non ha confermato il selettore (vedi reason)."""
    capability_reason: str | None = None
    """Perche' capability e' null (regola senza template / ABI non recuperata). Mai
    vuoto quando capability e' null dopo il deep; null se capability c'e'."""
    evidence: dict[str, Any] = Field(default_factory=dict)


class Asset(_Base):
    token: str
    symbol: str | None = None
    amount: str
    usd: float | None = None


class Tvl(_Base):
    usd_estimate: float
    known: bool = False
    """False = NON misurato (usd_estimate non significativo, fattore neutro nello score).
    True = misurato col `method` indicato. Distingue 'zero dollari' da 'non misurato'."""
    reason: str | None = None
    """Quando known=False: PERCHE' non e' stato misurato (RPC giu', non richiesto, non
    misurabile). Mai vuoto se known=False; null se known=True. Niente 0.0 senza etichetta."""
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


# --------------------------------------------------------------------------- #
# effective_risk: quanto una condizione rilevata e' DAVVERO percorribile.
# Regola non negoziabile: il valore sconosciuto e' `None` (null), mai 0, mai un
# default ottimistico. Ogni numero osservabile porta con se' evidenza e confidence.
# --------------------------------------------------------------------------- #
class Evidence(_Base):
    """Da dove viene un'osservazione. `ref` e `block` possono mancare."""

    source: str                      # es. "dispatcher", "receipt_logs", "fork_sim", "storage_slot"
    ref: str | None = None           # es. selettore, slot, tx hash, path
    block: int | None = None


class Observation(_Base):
    """Un valore osservato + quanto ci credo + perche'.

    `value=None` significa "non lo so": e' diverso da un valore noto pari a 0.
    """

    value: Any = None
    confidence: Confidence = Confidence.NONE
    evidence: list[Evidence] = Field(default_factory=list)


class ReachScope(_Base):
    """Dove si applica la raggiungibilita': selettore o range di PC della funzione."""

    kind: Literal["selector", "function_range"] | None = None
    selector: str | None = None
    pc_start: int | None = None
    pc_end: int | None = None


class Reachability(_Base):
    # entry.value in {"public","role_gated","owner_only","internal_only","unknown"}
    entry: Observation = Field(default_factory=Observation)
    requires_role: Observation = Field(default_factory=Observation)      # value: str|null
    callable_by_eoa: Observation = Field(default_factory=Observation)    # value: bool|null
    scope: ReachScope = Field(default_factory=ReachScope)


class ValuePath(_Base):
    moves_value: Observation = Field(default_factory=Observation)                 # bool|null
    # value_kind.value in {"native","erc20","erc721","erc1155","accounting_only","none","unknown"}
    value_kind: Observation = Field(default_factory=Observation)
    destination_controllable: Observation = Field(default_factory=Observation)    # bool|null
    max_outflow_estimate: Observation = Field(default_factory=Observation)        # decimal|null
    # outflow_basis.value in {"balance","reserves","accounting","logs","unknown"}
    outflow_basis: Observation = Field(default_factory=Observation)


class Atomicity(_Base):
    single_tx: Observation = Field(default_factory=Observation)                   # bool|null
    blocks_required: Observation = Field(default_factory=Observation)             # int|null
    capital_required_usd: Observation = Field(default_factory=Observation)        # decimal|null
    # capital_source.value in {"none","own","flash","external","unknown"}
    capital_source: Observation = Field(default_factory=Observation)
    state_persists_across_blocks: Observation = Field(default_factory=Observation)  # bool|null


class Guard(_Base):
    kind: Literal[
        "pause", "timelock", "per_tx_cap", "owner_veto", "allowlist",
        "reentrancy_guard", "deadline", "circuit_breaker", "upgradeable_admin",
    ]
    active: bool | None = None       # None = non determinato (diverso da "inattiva")
    evidence: list[Evidence] = Field(default_factory=list)


class Competition(_Base):
    public_visibility: Observation = Field(default_factory=Observation)      # bool|null
    expected_window_blocks: Observation = Field(default_factory=Observation)  # int|null
    ordering_sensitive: Observation = Field(default_factory=Observation)      # bool|null


class Precondition(_Base):
    description: str
    satisfied: bool | None = None    # None = non verificabile dai dati in mano
    evidence: list[Evidence] = Field(default_factory=list)


class EffectiveRiskBucket(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EffectiveRisk(_Base):
    """Stima di percorribilita' reale: gate di eleggibilita' + score spiegabile.

    Costruito senza argomenti da' tutto a `null`/`none`: e' lo stato "non so",
    usato per i finding gia' emessi e come base prima del popolamento.
    """

    reachability: Reachability = Field(default_factory=Reachability)
    value_path: ValuePath = Field(default_factory=ValuePath)
    atomicity: Atomicity = Field(default_factory=Atomicity)
    guards: list[Guard] = Field(default_factory=list)
    competition: Competition = Field(default_factory=Competition)
    preconditions: list[Precondition] = Field(default_factory=list)

    # gate
    eligible: bool = False
    blocking_reasons: list[str] = Field(default_factory=list)

    # risultato (null finche' non calcolato: mai 0 di default)
    value: float | None = None
    bucket: EffectiveRiskBucket = EffectiveRiskBucket.NONE
    components: list[ScoreComponent] = Field(default_factory=list)
    config_version: str | None = None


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
    capability: Capability | None = None
    """Capability del finding = quella del segnale della REGOLA PRIMARIA (severita'
    massima). Comodita' a livello finding: chi legge sa subito se e' azionabile senza
    scorrere i segnali. Il dettaglio per-segnale resta in `signals[].capability`."""
    capability_reason: str | None = None
    """Perche' capability a livello finding e' null. Mai vuoto quando capability e' null
    dopo il deep; null se capability c'e'."""
    tvl: Tvl
    score: Score
    dedup: DedupInfo
    deep: DeepResult | None = None
    effective_risk: EffectiveRisk | None = None
    links: Links = Field(default_factory=Links)


class Feedback(_Base):
    """POST /findings/{id}/feedback - chiude il loop di calibrazione."""

    finding_id: str
    decision: Literal["rescued", "ignored", "false_positive", "missed", "duplicate"]
    outcome: str | None = None
    notes: str | None = None
    reported_at: datetime | None = None
