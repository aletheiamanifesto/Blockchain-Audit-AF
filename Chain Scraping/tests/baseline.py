"""Generatore DETERMINISTICO del report, per il golden di regressione (regola 2).

Il report prodotto su un fixture noto deve restare byte-identico tra due run e, da
F1 in poi, byte-identico al golden committato *a parte i campi nuovi*. Per renderlo
deterministico qui si:

  - congela il clock (`time.time` e `datetime.now`) a un istante fisso T0;
  - fissa indirizzo/blocco/timestamp di ogni caso (finding_id stabile, age costante);
  - elimina i soli campi d'envelope volatili (`event_id`=ulid, `emitted_at`=now) prima
    del confronto: sono gli unici campi legittimamente non deterministici.

Serve sia a `scripts/gen_baseline` (scrive il golden) sia a `test_report_baseline`
(lo riverifica). Nessun I/O di rete: `analyze_deployment` e' puro dato il bytecode.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from unittest import mock

from scout.chains.evm import ChainConfig, EvmChain
from scout.ingest.block_reader import DeploymentRecord
from scout.pipeline import analyze_deployment

FIXTURES = Path(__file__).parent / "fixtures" / "corpus_real"
BASELINE_PATH = Path(__file__).parent / "fixtures" / "report_baseline.json"

T0 = 1_700_000_000               # istante congelato (clock del percorso d'output)
FIXED_AGE = 10 * 86_400          # 10 giorni: dentro un bucket stabile di freshness_factor
FIXED_BLOCK = 21_000_000
# campi d'envelope non deterministici: esclusi dal confronto (regola 3)
VOLATILE = {"event_id", "emitted_at"}


def _synth_address(name: str) -> str:
    """Indirizzo deterministico da nome caso (finding_id stabile tra run)."""
    return "0x" + hashlib.sha256(name.encode()).hexdigest()[:40]


def _cfg() -> ChainConfig:
    return ChainConfig(id=1, name="ethereum", rpc_url="http://localhost:0", eip6780=True)


def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items() if k not in VOLATILE}
    if isinstance(obj, list):
        return [_strip_volatile(x) for x in obj]
    return obj


def build_findings() -> list[Any]:
    """Genera i Finding (pydantic) del corpus, con clock congelato. event_id/emitted_at
    restano presenti (servono a store/emit); il determinismo vale sul resto."""
    manifest = json.loads((FIXTURES / "manifest.json").read_text())
    chain = EvmChain(_cfg())
    ts_hex = hex(T0 - FIXED_AGE)
    out: list[Any] = []
    frozen = mock.Mock()
    frozen.time.return_value = float(T0)
    with mock.patch("scout.pipeline.time", frozen):
        for case in manifest["cases"]:
            code = "0x" + (FIXTURES / case["file"]).read_text().strip().removeprefix("0x")
            dep = DeploymentRecord(
                chain_id=1, address=_synth_address(case["name"]),
                deployer="0x" + "00" * 20, tx_hash="0x" + "00" * 32,
                block_number=FIXED_BLOCK, block_hash="0x" + "11" * 32,
                block_timestamp=T0 - FIXED_AGE, tx_index=0,
            )
            f = analyze_deployment(chain, dep, code, storage={}, timestamp_hex=ts_hex)
            if f is not None:
                out.append(f)
    return out


def build_report() -> list[dict[str, Any]]:
    """Report deterministico: findings serializzati, envelope volatile rimosso, ordinati."""
    findings = [_strip_volatile(f.model_dump(mode="json")) for f in build_findings()]
    findings.sort(key=lambda d: d.get("finding_id", ""))
    return findings


def canonical(findings: list[dict[str, Any]]) -> str:
    return json.dumps(findings, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
