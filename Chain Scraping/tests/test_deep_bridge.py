"""Test del ponte scout -> baaf (scout/deep).

Non richiedono rete ne' forge: il collector di baaf e' iniettato (monkeypatch).
Se baaf non e' importabile (src assente), i test che lo richiedono vengono skippati.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from scout.contract.schema import (
    Bucket,
    ChainRef,
    ContractRef,
    DedupInfo,
    Finding,
    Links,
    Score,
    ScoreComponent,
    Severity,
    Signal,
    Stage,
    Tvl,
)
from scout.deep import DeepConfig, baaf_available, run_deep, run_deep_many, should_deep
from scout.deep.bridge import _rescored


def _finding(bucket: Bucket, value: float = 80.0, addr: str = "0xabc") -> Finding:
    return Finding(
        event_id="e", finding_id="f", stage=Stage.FAST, emitted_at=datetime.now(timezone.utc),
        chain=ChainRef(id=1, name="ethereum", block=1, block_hash="0x0"),
        contract=ContractRef(address=addr, code_hash="0x", code_hash_skeleton="0x", size_bytes=10),
        signals=[Signal(rule_id="R01_UNPROTECTED_INIT", severity=Severity.CRITICAL,
                        confidence=0.8, title="init")],
        tvl=Tvl(usd_estimate=0.0),
        score=Score(value=value, bucket=bucket, components=[]),
        dedup=DedupInfo(family_key="k"), links=Links(),
    )


# --- unita' pure (nessun baaf) --------------------------------------------- #
def test_should_deep_filters_buckets():
    assert should_deep(_finding(Bucket.DEEP))
    assert should_deep(_finding(Bucket.ALERT))
    assert not should_deep(_finding(Bucket.WATCH))
    assert not should_deep(_finding(Bucket.NOISE))


def test_rescore_promotes_on_confirm():
    s = Score(value=60.0, bucket=Bucket.DEEP, components=[ScoreComponent(name="pattern", value=60.0)])
    promoted = _rescored(s, confirmed=True)
    assert promoted.bucket == Bucket.ALERT
    assert promoted.value >= 85.0
    assert any(c.name == "deep_confirmed" for c in promoted.components)


def test_rescore_noop_without_confirm():
    s = Score(value=60.0, bucket=Bucket.DEEP, components=[])
    assert _rescored(s, confirmed=False) is s


# --- integrazione con baaf iniettato --------------------------------------- #
VULN = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract V {
  address public owner; bool initialized;
  function initialize(address o) external { owner = o; initialized = true; }
  function withdraw() external { payable(msg.sender).transfer(address(this).balance); }
}"""


@pytest.fixture
def baaf():
    if not baaf_available():
        pytest.skip("baaf non importabile (src assente)")
    import baaf.collector as col
    return col


def test_no_source(baaf, monkeypatch):
    def boom(addr, chain):
        raise RuntimeError("non verificato")
    monkeypatch.setattr(baaf, "fetch_source", boom)

    f = run_deep(_finding(Bucket.DEEP), DeepConfig())
    assert f.deep is not None
    assert f.deep.status == "no_source"
    assert f.deep.source_available is False
    assert f.stage == Stage.DEEP
    assert f.revision == 2


def test_ok_static(baaf, monkeypatch):
    from baaf.models import ContractSource
    monkeypatch.setattr(
        baaf, "fetch_source",
        lambda addr, chain: ContractSource(name="V", address=addr, chain=chain, files={"V.sol": VULN}),
    )

    f = run_deep(_finding(Bucket.DEEP), DeepConfig(static_only=True))
    assert f.deep.status == "ok"
    assert f.deep.source_available is True
    kinds = {tf.get("detector") for tf in f.deep.tool_findings}
    # baaf deve riconoscere l'initializer non protetto a livello sorgente
    assert any("initializer" in (k or "") for k in kinds)
    # static_only non ha PoC -> nessuna promozione a ALERT
    assert f.score.bucket == Bucket.DEEP


def test_delegation_routes_analysis_to_implementation(baaf, monkeypatch):
    """EIP-7702: il deep stage deve recuperare sorgente/bytecode dall'IMPLEMENTAZIONE
    puntata (contract.delegation), non dall'EOA — che di suo non ha codice."""
    from baaf.models import ContractSource

    seen: list[str] = []

    def record(addr, chain):
        seen.append(addr)
        return ContractSource(name="V", address=addr, chain=chain, files={"V.sol": VULN})

    monkeypatch.setattr(baaf, "fetch_source", record)

    eoa = "0xead0d26003fc3b73f04a05db97e63d660a44f99f"
    impl = "0xe40ccb2d94975c51bff0c004efdfd9b3a5796fa4"
    f = _finding(Bucket.DEEP, addr=eoa)
    f = f.model_copy(update={"contract": f.contract.model_copy(update={"delegation": impl})})

    out = run_deep(f, DeepConfig(static_only=True))
    # il collector e' stato interrogato sull'implementazione, non sull'EOA
    assert seen == [impl]
    # ma l'identita' del finding resta l'EOA
    assert out.contract.address == eoa
    assert out.contract.delegation == impl


def test_no_delegation_uses_contract_address(baaf, monkeypatch):
    """Senza delega il comportamento e' invariato: si analizza l'indirizzo stesso."""
    from baaf.models import ContractSource

    seen: list[str] = []
    monkeypatch.setattr(
        baaf, "fetch_source",
        lambda addr, chain: (seen.append(addr),
                             ContractSource(name="V", address=addr, chain=chain,
                                            files={"V.sol": VULN}))[1],
    )
    f = _finding(Bucket.DEEP, addr="0xdeadbeef")
    run_deep(f, DeepConfig(static_only=True))
    assert seen == ["0xdeadbeef"]


def test_run_deep_many_budget_and_filter(baaf, monkeypatch):
    from baaf.models import ContractSource
    monkeypatch.setattr(
        baaf, "fetch_source",
        lambda addr, chain: ContractSource(name="V", address=addr, chain=chain, files={"V.sol": VULN}),
    )

    findings = [
        _finding(Bucket.NOISE, value=10, addr="0x1"),
        _finding(Bucket.DEEP, value=70, addr="0x2"),
        _finding(Bucket.ALERT, value=90, addr="0x3"),
    ]
    out = run_deep_many(findings, DeepConfig(static_only=True), budget=1)

    # budget=1 -> solo il piu' severo (ALERT, value 90) viene analizzato
    deepened = [f for f in out if f.deep is not None]
    assert len(deepened) == 1
    assert deepened[0].contract.address == "0x3"
    # i non analizzati restano FAST
    assert {f.stage for f in out if f.deep is None} == {Stage.FAST}


# --- diagnostica: dipendenza mancante != percorso mancante ------------------ #
def test_baaf_diagnostic_distingue_dipendenza_da_percorso(monkeypatch):
    """Il messaggio deve dire 'manca la dipendenza X', non 'verifica che src sia presente',
    quando src c'e' ma l'import fallisce per una dipendenza del motore (es. web3)."""
    import builtins

    from scout.deep import bridge

    # src esiste (percorso giusto): lo garantiamo puntando a una dir reale
    monkeypatch.setattr(bridge, "_repo_root", lambda: bridge.Path("/"))  # "/" esiste, "/src" no di norma
    monkeypatch.setattr(bridge, "_ensure_baaf_importable", lambda: None)

    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "baaf.pipeline" or name == "baaf":
            raise ModuleNotFoundError("No module named 'web3'", name="web3")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    # forziamo src presente
    monkeypatch.setattr(bridge.Path, "is_dir", lambda self: True)

    ok, msg = bridge.baaf_diagnostic()
    assert ok is False
    assert "web3" in msg
    assert "dipendenza" in msg.lower()
    assert "src sia presente" not in msg  # mai piu' il messaggio fuorviante
    assert "evmole" in msg.lower()  # dice che l'ABI offline gira comunque


def test_baaf_diagnostic_percorso_assente(monkeypatch):
    import builtins

    from scout.deep import bridge

    monkeypatch.setattr(bridge, "_ensure_baaf_importable", lambda: None)
    monkeypatch.setattr(bridge.Path, "is_dir", lambda self: False)  # src assente

    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name.startswith("baaf"):
            raise ModuleNotFoundError("No module named 'baaf'", name="baaf")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    ok, msg = bridge.baaf_diagnostic()
    assert ok is False
    assert "assente" in msg.lower()
