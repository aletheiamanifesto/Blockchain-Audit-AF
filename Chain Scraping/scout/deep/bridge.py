"""Ponte scout (fast path) -> baaf (deep engine).

scout triaga a flusso, sul bytecode, milioni di contratti e assegna un bucket
(NOISE / WATCH / DEEP / ALERT). Questo modulo prende i finding in bucket alto e
li passa al motore di analisi profonda `baaf`: recupero del sorgente verificato,
analisi statica, triage, e - dove RPC/forge sono disponibili - PoC su fork con
il *verifier* anti-falsi-positivi. L'esito riempie `Finding.deep` (campo gia'
previsto dallo schema v1), promuove lo stadio a DEEP e ri-valuta il bucket.

Uso difensivo (whitehat early-warning / responsible disclosure): il deep stage
esegue i PoC solo su stato forkato o locale, mai contro contratti live di terzi,
e non produce exploit pronti all'uso. L'output e' una conferma riproducibile di
una debolezza, da segnalare, non da armare.

Il modulo e' isolato: importa baaf solo quando serve (lazy), cosi' scout resta
eseguibile anche dove baaf non e' installato.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from scout.contract.schema import (
    Bucket,
    DeepResult,
    Finding,
    Score,
    ScoreComponent,
    Stage,
)

# Bucket che meritano il deep stage.
DEEP_BUCKETS: frozenset[Bucket] = frozenset({Bucket.DEEP, Bucket.ALERT})

# Nome chain scout -> chiave chain attesa da baaf (collector/config).
# baaf usa "mainnet" come alias storico di Ethereum; il resto passa invariato e
# viene risolto via registro multi-chain + Sourcify.
BAAF_CHAIN_MAP: dict[str, str] = {
    "ethereum": "mainnet",
}

_NOOP: Callable[[str], None] = lambda _msg: None


def _repo_root() -> Path:
    # .../<repo>/Chain Scraping/scout/deep/bridge.py -> parents[3] = <repo>
    return Path(__file__).resolve().parents[3]


def _ensure_baaf_importable() -> None:
    """Aggiunge <repo>/src al path se baaf non e' gia' installato."""
    try:
        import baaf  # noqa: F401
        return
    except Exception:  # noqa: BLE001
        src = _repo_root() / "src"
        if src.is_dir() and str(src) not in sys.path:
            sys.path.insert(0, str(src))


def baaf_available() -> bool:
    _ensure_baaf_importable()
    try:
        import baaf.pipeline  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


# dipendenze runtime del motore deep `baaf` (non di scout): la loro assenza NON e'
# un problema di percorso. Serve a dare un messaggio onesto invece di "src assente".
_BAAF_RUNTIME_DEPS = ("web3", "anthropic", "rich", "typer", "dotenv")


def baaf_diagnostic() -> tuple[bool, str]:
    """(disponibile, messaggio). Distingue i due fallimenti che sembravano uno solo:

    - `<repo>/src` assente o pacchetto baaf non trovato  -> problema di PERCORSO;
    - baaf c'e' ma importa web3/anthropic/rich/typer/dotenv che mancano nel venv
      -> problema di DIPENDENZE (il percorso e' giusto).

    Il recupero ABI offline (evmole) gira comunque: lo diciamo, cosi' l'utente sa
    che `deep` resta utile anche senza il motore pesante.
    """
    _ensure_baaf_importable()
    src = _repo_root() / "src"
    try:
        import baaf.pipeline  # noqa: F401
        return True, "baaf disponibile"
    except ModuleNotFoundError as exc:
        missing = exc.name or "?"
        if not src.is_dir():
            return False, (f"baaf non importabile: {src} assente "
                           f"(il pacchetto baaf non e' nel repo).")
        if missing == "baaf" or missing.startswith("baaf"):
            return False, (f"baaf non importabile: pacchetto baaf non trovato sotto {src} "
                           f"(manca il modulo '{missing}').")
        hint = "web3, anthropic, rich, typer, python-dotenv" \
            if missing in _BAAF_RUNTIME_DEPS else missing
        return False, (
            f"baaf e' presente ({src}) ma manca la dipendenza '{missing}'. "
            f"Non e' un problema di percorso: installa i requisiti del motore deep "
            f"({hint}) nel venv. Il recupero ABI offline (evmole) gira comunque."
        )
    except Exception as exc:  # noqa: BLE001
        return False, f"baaf non importabile: {type(exc).__name__}: {exc}"


@dataclass
class DeepConfig:
    """Parametri del deep stage."""

    static_only: bool = False
    """Forza solo statica+piano (niente LLM/PoC), anche se le chiavi ci sono."""

    fork: bool = True
    """Se True, prova a forkare ed eseguire i PoC quando un RPC e' disponibile."""

    rpc_map: dict[str, str] = field(default_factory=dict)
    """chain scout -> URL RPC per il fork (scavalca il RPC_ENV di baaf).

    scout conosce gia' l'RPC di ogni chain (ChainConfig.rpc_url): passandolo qui
    il deep stage puo' forkare anche le chain non cablate in baaf.config."""

    workdir: str = "workspace/deep"
    """Cartella di lavoro di Foundry (effimera)."""

    promote_on_confirm: bool = True
    """Se un PoC e' confermato dal verifier, promuove il bucket ad ALERT."""

    allow_bytecode: bool = True
    """Percorso B: se il sorgente non e' verificato, ricostruisci dal bytecode
    (ABI via evmole + decompilazione opzionale) e analizza comunque. La conferma
    resta empirica (PoC su fork del contratto gia' deployato)."""

    on_event: Callable[[str], None] = _NOOP


def should_deep(finding: Finding) -> bool:
    """True se il finding e' in un bucket che merita il deep stage."""
    return finding.score.bucket in DEEP_BUCKETS


# --------------------------------------------------------------------------- #
# Mappatura esito baaf -> DeepResult dello schema scout
# --------------------------------------------------------------------------- #
def _severity_str(sev: Any) -> str:
    return getattr(sev, "value", str(sev))


def _hints_to_tool_findings(report: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for h in getattr(report, "hints", []) or []:
        out.append(
            {
                "kind": "static_hint",
                "detector": getattr(h, "detector", ""),
                "severity": _severity_str(getattr(h, "severity", "")),
                "description": getattr(h, "description", ""),
                "location": getattr(h, "location", ""),
            }
        )
    for f in getattr(report, "findings", []) or []:
        hyp = getattr(f, "hypothesis", None)
        out.append(
            {
                "kind": "confirmed_poc",
                "vuln_type": getattr(hyp, "vuln_type", ""),
                "severity": _severity_str(getattr(hyp, "severity", "")),
                "function": getattr(hyp, "function", ""),
                "poc_present": bool(getattr(f, "poc_code", "")),
            }
        )
    return out


def _confirmed(report: Any) -> bool:
    return bool(getattr(report, "findings", []))


def _rescored(score: Score, confirmed: bool) -> Score:
    """Promuove il bucket ad ALERT quando il deep stage conferma un exploit."""
    if not confirmed:
        return score
    components = list(score.components) + [
        ScoreComponent(name="deep_confirmed", value=100.0, note="PoC confermato dal verifier baaf")
    ]
    return score.model_copy(
        update={"value": max(score.value, 85.0), "bucket": Bucket.ALERT, "components": components}
    )


# --------------------------------------------------------------------------- #
# Core
# --------------------------------------------------------------------------- #
def run_deep(finding: Finding, cfg: DeepConfig | None = None) -> Finding:
    """Esegue il deep stage su un finding e ritorna una *nuova* copia arricchita.

    Non solleva mai: ogni errore finisce in DeepResult.status. Il finding
    originale non viene mutato.
    """
    cfg = cfg or DeepConfig()
    ev = cfg.on_event
    addr = finding.contract.address
    chain = finding.chain.name

    # EIP-7702: il finding e' un EOA delegato; il codice (e quindi sorgente,
    # bytecode, selettori) sta all'IMPLEMENTAZIONE puntata, non sull'EOA — che di
    # suo non ha codice. Si instrada ogni recupero del collector sul target di
    # delega, mantenendo `addr` solo per identita'/log. Senza delega: invariato.
    analysis_addr = finding.contract.delegation or addr
    if analysis_addr != addr:
        ev(f"[deep] delega 7702: analizzo l'implementazione {analysis_addr} "
           f"(non l'EOA {addr})")

    if not baaf_available():
        deep = DeepResult(status="error", source_available=False,
                           tool_findings=[{"kind": "bridge", "error": "baaf non importabile"}])
        return finding.model_copy(update={"deep": deep, "stage": Stage.DEEP,
                                          "revision": finding.revision + 1})

    _ensure_baaf_importable()
    from baaf.collector import fetch_source, fetch_bytecode, reconstruct_source, recovery_meta
    from baaf.config import CONFIG
    from baaf.pipeline import run_pipeline

    baaf_chain = BAAF_CHAIN_MAP.get(chain, chain)

    # 2. fork_url: prima la mappa esplicita (scout), poi baaf.config
    fork_url = None
    if cfg.fork:
        fork_url = cfg.rpc_map.get(chain) or CONFIG.rpc_url(baaf_chain) or None

    # 1. sorgente verificato; se manca, PERCORSO B: ricostruzione dal bytecode
    t0 = time.perf_counter()
    recovery: dict | None = None
    try:
        ev(f"[deep] {addr} ({chain}): recupero sorgente...")
        source = fetch_source(analysis_addr, baaf_chain)
    except Exception as exc:  # noqa: BLE001
        rpc = cfg.rpc_map.get(chain) or CONFIG.rpc_url(baaf_chain) or None
        if not cfg.allow_bytecode or not rpc:
            ev(f"[deep] sorgente non disponibile: {exc}")
            deep = DeepResult(status="no_source", source_available=False,
                              tool_findings=[{"kind": "collector", "error": str(exc)[:200]}])
            return finding.model_copy(update={"deep": deep, "stage": Stage.DEEP,
                                              "revision": finding.revision + 1})
        try:
            ev(f"[deep] non verificato; percorso B: ricostruisco dal bytecode...")
            code = fetch_bytecode(analysis_addr, rpc)
            source = reconstruct_source(analysis_addr, baaf_chain, code)
            recovery = recovery_meta(analysis_addr, baaf_chain, code)
            ev(f"[deep] ricostruiti {recovery['functions']} selettori "
               f"(evmole={recovery['tools'].get('evmole')}, "
               f"heimdall={recovery['tools'].get('heimdall')})")
        except Exception as exc2:  # noqa: BLE001
            ev(f"[deep] ricostruzione fallita: {exc2}")
            deep = DeepResult(status="no_source", source_available=False,
                              tool_findings=[{"kind": "bytecode", "error": str(exc2)[:200]}])
            return finding.model_copy(update={"deep": deep, "stage": Stage.DEEP,
                                              "revision": finding.revision + 1})

    # 3. static_only se richiesto o se manca la chiave LLM (triage/PoC inagibili)
    static_only = cfg.static_only or not CONFIG.anthropic_api_key
    if static_only and not cfg.static_only:
        ev("[deep] ANTHROPIC_API_KEY assente: eseguo solo statica+piano.")

    # 4. pipeline baaf
    try:
        report = run_pipeline(
            source,
            static_only=static_only,
            fork_url=fork_url,
            workdir=cfg.workdir,
            on_event=lambda m: ev(f"    {m}"),
        )
    except Exception as exc:  # noqa: BLE001
        ev(f"[deep] pipeline errore: {exc}")
        deep = DeepResult(status="error", source_available=True,
                          tool_findings=[{"kind": "pipeline", "error": str(exc)[:200]}])
        return finding.model_copy(update={"deep": deep, "stage": Stage.DEEP,
                                          "revision": finding.revision + 1})

    confirmed = _confirmed(report)
    tool_findings = _hints_to_tool_findings(report)
    if recovery is not None:
        tool_findings.insert(0, recovery)  # in testa: dice che e' analisi da bytecode
    deep = DeepResult(
        status="ok",
        source_available=recovery is None,  # False = analizzato dal bytecode (percorso B)
        tool_findings=tool_findings,
        max_extractable_usd=None,  # baaf verifica il profitto come booleano, non in USD
        exploit_calldata=None,     # il PoC e' un test Foundry, non calldata grezza
        fork_block=None,
        storage_layout=None,
    )
    dt = (time.perf_counter() - t0) * 1000
    ev(f"[deep] {addr}: {deep.status} "
       f"({len(deep.tool_findings)} tool_findings, confermato={confirmed}, {dt:.0f} ms)")

    score = _rescored(finding.score, confirmed) if cfg.promote_on_confirm else finding.score

    # ponte fork -> effective_risk: i campi che solo il fork stabilisce
    # (atomicita', destinazione controllabile, movimento di valore) vengono scritti
    # con evidenza fork_sim quando il PoC e' CONFERMATO; poi si ri-valuta il gate.
    eff_update: dict = {}
    if finding.effective_risk is not None:
        from scout.fastpath.effective_risk import confirm_from_fork

        _rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        primary = max(finding.signals, key=lambda s: _rank.get(s.severity.value, 0),
                      default=None)
        if primary is not None:
            eff = confirm_from_fork(
                finding.effective_risk.model_copy(deep=True),
                confirmed=confirmed,
                primary_rule=primary.rule_id,
                tvl_usd=finding.tvl.usd_estimate,
            )
            eff_update["effective_risk"] = eff
            if confirmed:
                ev(f"[deep] effective_risk: eleggibile={eff.eligible} "
                   f"value={eff.value} bucket={eff.bucket.value}")

    return finding.model_copy(
        update={"deep": deep, "stage": Stage.DEEP, "revision": finding.revision + 1,
                "score": score, **eff_update}
    )


def run_deep_many(
    findings: list[Finding],
    cfg: DeepConfig | None = None,
    *,
    budget: int | None = None,
    only_buckets: bool = True,
) -> list[Finding]:
    """Esegue il deep stage su una lista di finding.

    only_buckets=True filtra ai bucket DEEP/ALERT. `budget` limita quante analisi
    profonde lanciare (le piu' severe prima), per tenere sotto controllo tempo/costo.
    Ritorna la lista completa: i finding non analizzati sono restituiti invariati.
    """
    cfg = cfg or DeepConfig()
    picked = [f for f in findings if (not only_buckets) or should_deep(f)]
    picked.sort(key=lambda f: f.score.value, reverse=True)
    if budget is not None:
        picked = picked[:budget]
    picked_ids = {id(f) for f in picked}

    out: list[Finding] = []
    for f in findings:
        out.append(run_deep(f, cfg) if id(f) in picked_ids else f)
    return out
