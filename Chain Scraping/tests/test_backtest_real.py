"""Backtest sul corpus REALE (tests/fixtures/corpus_real): invarianti del sistema.

Negativi = bytecode mainnet di blue-chip verificati; positivi = riproduzioni
compilate con overlay fork-confermato. Deterministico/offline (legge i .hex
committati). Verifica che il GATE+SCORE rendano il sistema preciso anche quando
le singole regole sparano sui blue-chip (R03/R05/R06/R11)."""

from __future__ import annotations

from scout.backtest import load_corpus, run


def test_corpus_loads():
    corpus = load_corpus()
    assert len(corpus) >= 15
    assert any(c.case.label == "vuln" for c in corpus)
    assert any(c.case.label == "safe" for c in corpus)


def test_zero_false_positives_on_real_bluechips():
    """Invariante centrale: NESSUN blue-chip reale diventa eligible o supera 75,
    anche quando una regola scatta su di esso (es. AAVE->R06, steakUSDC->R11)."""
    res = run()
    for d in res["detail"]:
        tier = res["tier_of"].get(d["name"])
        if tier != "blue_chip":
            continue
        assert d["eligible"] in (False, None), f"{d['name']} eligible dove non dovrebbe"
        assert (d["value"] or 0) < 75.0, f"{d['name']} supera la soglia di alert"


def test_fp_rate_within_target():
    res = run()
    at75 = next(s for s in res["sweep"] if s["threshold"] == 75.0)
    assert at75["fp"] == 0
    assert at75["fp_per_1000"] <= 20.0  # target MVP


def test_takeover_recall_at_75():
    """Il path di alert cattura i takeover confermati (init/upgrade non protetti)."""
    res = run()
    assert res["tiers"]["takeover"]["recall"] >= 0.6


def test_confirmed_takeovers_are_eligible():
    res = run()
    det = {d["name"]: d for d in res["detail"]}
    for name in ("pos_unprotected_init", "pos_unprotected_upgrade"):
        assert det[name]["eligible"] is True
        assert det[name]["value"] >= 75.0


def test_watch_and_lowsev_stay_subthreshold():
    """R11 (donation) e selfdestruct restano sotto la soglia di alert by design."""
    res = run()
    assert res["tiers"].get("watch", {}).get("recall", 0) == 0.0
    assert res["tiers"].get("lowsev", {}).get("recall", 0) == 0.0


def test_known_cfg_miss_is_documented():
    """Limite noto: mint con SSTORE fattorizzato fuori dal range del selettore non
    viene rilevato (scoping shallow). Bloccato come aspettativa: se un giorno le
    regole seguiranno il call-graph, questo test va aggiornato deliberatamente."""
    res = run()
    miss = next(d for d in res["detail"] if d["name"] == "miss_unprotected_mint_factored")
    assert miss["detected"] is False
    assert miss["value"] is None  # nessun segnale emesso
