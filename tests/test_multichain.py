"""Test dei cataloghi per famiglia e dei detector statici non-EVM."""
from pathlib import Path

from baaf.adapters import adapter_for_chain
from baaf.chains import Family
from baaf.collector import load_local
from baaf.knowledge import family_catalog
from baaf.static.multichain_patterns import run_family_patterns

EX = Path(__file__).parent.parent / "examples" / "multichain"
VALID = {"static", "dynamic", "blockchain"}
SEV = {"critical", "high", "medium", "low", "info"}


def test_family_catalogs_load():
    for fam in ("svm", "move", "wasm", "tvm"):
        rows = family_catalog(fam)
        assert rows, fam
        for e in rows:
            assert e.vuln_class in VALID, (fam, e.slug, e.vuln_class)
            assert e.severity in SEV, (fam, e.slug, e.severity)


def test_solana_detector():
    src = load_local(EX / "solana" / "missing_signer.rs")
    slugs = {h.detector.replace("pattern:", "") for h in run_family_patterns(src, "svm")}
    assert "missing-signer-check" in slugs
    assert "arbitrary-cpi" in slugs
    assert "integer-overflow-rust" in slugs


def test_solana_overflow_detector():
    src = load_local(EX / "solana" / "overflow.rs")
    slugs = {h.detector.replace("pattern:", "") for h in run_family_patterns(src, "svm")}
    assert "integer-overflow-rust" in slugs


def test_move_detector():
    src = load_local(EX / "move" / "ability.move")
    slugs = {h.detector.replace("pattern:", "") for h in run_family_patterns(src, "move")}
    assert "ability-misuse" in slugs


def test_move_missing_signer():
    src = load_local(EX / "move" / "missing_signer.move")
    slugs = {h.detector.replace("pattern:", "") for h in run_family_patterns(src, "move")}
    assert "missing-signer-check" in slugs


def test_near_detector():
    src = load_local(EX / "near" / "missing_sender.rs")
    slugs = {h.detector.replace("pattern:", "") for h in run_family_patterns(src, "wasm")}
    assert "missing-predecessor-check" in slugs
    assert "integer-overflow-wasm" in slugs


def test_adapter_static_analyze_solana():
    # l'adattatore della chain esegue il detector giusto
    adapter = adapter_for_chain("solana")
    assert adapter.family == Family.SVM
    src = load_local(EX / "solana" / "missing_signer.rs")
    hints = adapter.static_analyze(src)
    assert any("missing-signer-check" in h.detector for h in hints)
