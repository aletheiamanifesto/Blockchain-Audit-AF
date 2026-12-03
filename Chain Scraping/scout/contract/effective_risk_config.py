"""Configurazione VERSIONATA di effective_risk: pesi, priors, gate, soglie.

Tutti i numeri della formula stanno qui, non sparsi nel codice: cambiare la
taratura significa cambiare (e versionare) questo file. `CONFIG_VERSION` finisce
nel finding (`effective_risk.config_version`) per rendere ogni score riproducibile.
"""

from __future__ import annotations

from dataclasses import dataclass, field

CONFIG_VERSION = "effective_risk.2026.12.1"

# prior per "classe" del finding (dalla regola primaria). Valore di base della
# percorribilita' prima di pesare raggiungibilita'/valore/atomicita'. Default
# conservativo per le regole non elencate.
# Prior = soffitto della classe quando tutto il resto allinea (pesi 1, nessuna
# penalita', size pieno). Un takeover confermato, pubblico, atomico e su un
# contratto finanziato E' critico: i soffitti delle classi di presa di controllo
# stanno percio' nell'alto 90. Tarati sul replay (vedi test_effective_risk_replay).
CLASS_PRIOR: dict[str, float] = {
    "R01_UNPROTECTED_INIT": 92.0,
    "R06_UNPROTECTED_UPGRADE": 95.0,
    "R10_UNPROTECTED_MINT": 90.0,
    "R12_UNPROTECTED_BURN": 80.0,
    "R07_HONEYPOT_TOKEN": 75.0,
    "R08_UNPROTECTED_SELFDESTRUCT": 70.0,
    "R03_DELEGATECALL": 45.0,
    "R04_SELFDESTRUCT": 30.0,
    "R05_TX_ORIGIN": 35.0,
}
CLASS_PRIOR_DEFAULT = 50.0

# pesi per dimensione: il valore sconosciuto (null) prende un peso conservativo,
# non 1.0 (non si premia l'ignoto) e non 0 (non si azzera un rischio non escluso).
REACH_WEIGHT: dict[str, float] = {
    "public": 1.00,
    "role_gated": 0.50,
    "owner_only": 0.30,
    "internal_only": 0.10,
    "unknown": 0.60,
}
VALUE_KIND_WEIGHT: dict[str, float] = {
    "native": 1.00,
    "erc20": 1.00,
    "erc721": 0.80,
    "erc1155": 0.80,
    "accounting_only": 0.20,  # il saldo si muove solo nel contabile: non e' un'uscita
    "none": 0.10,
    "unknown": 0.70,
}
VALUE_WEIGHT_MOVES_NULL = 0.60   # moves_value sconosciuto
VALUE_WEIGHT_MOVES_FALSE = 0.10  # moves_value esplicitamente False
ATOMICITY_WEIGHT: dict[str, float] = {
    "true": 1.00,    # single_tx True
    "null": 0.70,    # non simulato: conservativo
    "false": 0.50,   # multi-blocco: piu' difficile ma non impossibile
}

# penalita' per guardia ATTIVA: effetto moltiplicativo (1 - w).
GUARD_WEIGHT: dict[str, float] = {
    "pause": 0.60,
    "timelock": 0.50,
    "per_tx_cap": 0.40,
    "owner_veto": 0.70,
    "allowlist": 0.60,
    "reentrancy_guard": 0.50,
    "deadline": 0.20,
    "circuit_breaker": 0.60,
    "upgradeable_admin": 0.30,
}

# guardie che, se ATTIVE, rendono il finding non eleggibile (gate severo).
BLOCKING: frozenset[str] = frozenset({"pause", "timelock", "owner_veto", "circuit_breaker"})

# penalita' di competizione (front-running): se il trigger e' pubblico e
# l'ordinamento conta, la finestra reale e' stretta. Riduce la CATTURA attesa,
# non la gravita' della vulnerabilita': percio' e' mite (taglio ~10%), non dimezza.
COMPETITION_PENALTY = 0.90

# riferimento TVL per il size_factor logaritmico (USD).
REF_TVL = 10_000_000.0

# soglie dei bucket (estremo inferiore incluso).
@dataclass(frozen=True)
class Thresholds:
    low: float = 20.0
    medium: float = 40.0
    high: float = 65.0
    critical: float = 85.0


THRESHOLDS = Thresholds()


@dataclass(frozen=True)
class EffectiveRiskConfig:
    version: str = CONFIG_VERSION
    class_prior: dict[str, float] = field(default_factory=lambda: dict(CLASS_PRIOR))
    class_prior_default: float = CLASS_PRIOR_DEFAULT
    reach_weight: dict[str, float] = field(default_factory=lambda: dict(REACH_WEIGHT))
    value_kind_weight: dict[str, float] = field(default_factory=lambda: dict(VALUE_KIND_WEIGHT))
    value_weight_moves_null: float = VALUE_WEIGHT_MOVES_NULL
    value_weight_moves_false: float = VALUE_WEIGHT_MOVES_FALSE
    atomicity_weight: dict[str, float] = field(default_factory=lambda: dict(ATOMICITY_WEIGHT))
    guard_weight: dict[str, float] = field(default_factory=lambda: dict(GUARD_WEIGHT))
    blocking: frozenset[str] = BLOCKING
    competition_penalty: float = COMPETITION_PENALTY
    ref_tvl: float = REF_TVL
    thresholds: Thresholds = THRESHOLDS


CONFIG = EffectiveRiskConfig()
