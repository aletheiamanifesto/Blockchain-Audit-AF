"""Golden test dello schema `effective_risk`.

Due finding d'oro: uno completo (ogni campo valorizzato con evidenza) e uno
tutto a `null` (lo stato "non so"). Piu' i controlli di compatibilita':
il payload vecchio (senza effective_risk) resta leggibile, e il JSON Schema
committato e' in sincronia col modello.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from scout.contract.schema import (
    SCHEMA_VERSION,
    Atomicity,
    ChainRef,
    Competition,
    ContractRef,
    DedupInfo,
    EffectiveRisk,
    EffectiveRiskBucket,
    Evidence,
    Finding,
    Guard,
    Observation,
    Precondition,
    Reachability,
    ReachScope,
    Score,
    ScoreComponent,
    Stage,
    Tvl,
    ValuePath,
)

SCHEMA_FILE = Path(__file__).resolve().parents[1] / "schema" / "finding.schema.json"


def _base_finding(**over) -> Finding:
    """Finding minimale valido, senza effective_risk salvo override."""
    kw = dict(
        event_id="01J0",
        finding_id="0x" + "ab" * 16,
        stage=Stage.FAST,
        emitted_at=datetime(2026, 12, 3, tzinfo=timezone.utc),
        chain=ChainRef(id=1, name="ethereum", block=1, block_hash="0x0"),
        contract=ContractRef(
            address="0x" + "cd" * 20, code_hash="0x0", code_hash_skeleton="0x0", size_bytes=10
        ),
        tvl=Tvl(usd_estimate=0.0),
        score=Score(value=10.0, bucket="noise"),  # type: ignore[arg-type]
        dedup=DedupInfo(family_key="0x0"),
    )
    kw.update(over)
    return Finding(**kw)


def test_schema_version_is_v1_3():
    # v1.3: capability a livello finding + tvl.reason (additivi, nullable/default)
    assert SCHEMA_VERSION == "scout.finding.v1.3"


def test_v1_1_payload_without_capability_still_parses():
    """Retrocompatibilita': un payload v1.1 (senza capability/function_source/tvl.known,
    senza capability a livello finding, senza tvl.reason) resta valido e i nuovi campi
    tornano ai default."""
    f = _base_finding()
    payload = json.loads(f.model_dump_json(by_alias=True))
    payload["schema"] = "scout.finding.v1.1"
    for s in payload["signals"]:
        s.pop("capability", None)
        s.pop("capability_reason", None)
        s.pop("function_source", None)
    payload["tvl"].pop("known", None)
    payload["tvl"].pop("reason", None)
    payload.pop("capability", None)          # v1.3: capability a livello finding
    payload.pop("capability_reason", None)
    f2 = Finding.model_validate(payload)
    assert f2.finding_id == f.finding_id
    assert f2.tvl.known is False
    assert f2.tvl.reason is None
    assert f2.capability is None and f2.capability_reason is None
    assert all(s.capability is None and s.function_source is None for s in f2.signals)


def test_golden_all_null():
    """Finding con effective_risk esplicitamente 'non so': tutti i value None."""
    er = EffectiveRisk()
    f = _base_finding(effective_risk=er)
    f2 = Finding.model_validate_json(f.model_dump_json(by_alias=True))
    assert f2.effective_risk is not None
    assert f2.effective_risk.eligible is False
    assert f2.effective_risk.value is None
    assert f2.effective_risk.bucket == EffectiveRiskBucket.NONE
    # ogni osservabile e' null, non 0
    assert f2.effective_risk.reachability.callable_by_eoa.value is None
    assert f2.effective_risk.value_path.moves_value.value is None
    assert f2.effective_risk.value_path.max_outflow_estimate.value is None
    assert f2.effective_risk.atomicity.single_tx.value is None
    assert f2.effective_risk.guards == []
    assert f2.effective_risk.blocking_reasons == []


def test_golden_fully_populated():
    ev = [Evidence(source="dispatcher", ref="0x40c10f19", block=100)]
    er = EffectiveRisk(
        reachability=Reachability(
            entry=Observation(value="public", confidence="high", evidence=ev),
            requires_role=Observation(value=None, confidence="none"),
            callable_by_eoa=Observation(value=True, confidence="high", evidence=ev),
            scope=ReachScope(kind="selector", selector="0x40c10f19", pc_start=52, pc_end=120),
        ),
        value_path=ValuePath(
            moves_value=Observation(value=True, confidence="medium", evidence=ev),
            value_kind=Observation(value="erc20", confidence="medium", evidence=ev),
            destination_controllable=Observation(value=True, confidence="low", evidence=ev),
            max_outflow_estimate=Observation(value="1000.0", confidence="low", evidence=ev),
            outflow_basis=Observation(value="logs", confidence="low", evidence=ev),
        ),
        atomicity=Atomicity(
            single_tx=Observation(value=True, confidence="medium", evidence=ev),
            blocks_required=Observation(value=1, confidence="medium"),
            capital_required_usd=Observation(value="0", confidence="low"),
            capital_source=Observation(value="none", confidence="low"),
            state_persists_across_blocks=Observation(value=False, confidence="low"),
        ),
        guards=[Guard(kind="pause", active=False, evidence=ev)],
        competition=Competition(
            public_visibility=Observation(value=True, confidence="high", evidence=ev),
            expected_window_blocks=Observation(value=2, confidence="medium"),
            ordering_sensitive=Observation(value=True, confidence="medium"),
        ),
        preconditions=[Precondition(description="pool ha liquidita'", satisfied=True, evidence=ev)],
        eligible=True,
        blocking_reasons=[],
        value=72.5,
        bucket=EffectiveRiskBucket.HIGH,
        components=[ScoreComponent(name="base", value=80.0, note="class_prior*reach*value*atom")],
        config_version="effective_risk.2026.12.1",
    )
    f = _base_finding(effective_risk=er)
    f2 = Finding.model_validate_json(f.model_dump_json(by_alias=True))
    assert f2.effective_risk.eligible is True
    assert f2.effective_risk.value == 72.5
    assert f2.effective_risk.bucket == EffectiveRiskBucket.HIGH
    assert f2.effective_risk.reachability.entry.value == "public"
    assert f2.effective_risk.guards[0].kind == "pause"
    assert f2.effective_risk.components[0].name == "base"


def test_old_payload_without_effective_risk_still_parses():
    """Un payload v1 (senza il campo) resta valido: effective_risk -> None."""
    f = _base_finding()
    payload = json.loads(f.model_dump_json(by_alias=True))
    payload.pop("effective_risk", None)  # simula il vecchio consumer/produttore
    f2 = Finding.model_validate(payload)
    assert f2.effective_risk is None
    assert f2.finding_id == f.finding_id  # id invariato


def test_exported_json_schema_is_in_sync():
    """Il JSON Schema committato deve combaciare col modello (ri-esportalo se cambia)."""
    assert SCHEMA_FILE.exists(), "manca schema/finding.schema.json: esportalo"
    on_disk = SCHEMA_FILE.read_text()
    current = json.dumps(
        Finding.model_json_schema(), indent=2, ensure_ascii=False, sort_keys=True
    )
    assert on_disk.strip() == current.strip(), (
        "schema/finding.schema.json non aggiornato: riesportalo con lo stesso dump"
    )
