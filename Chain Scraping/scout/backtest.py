"""Backtest su corpus REALE: carica tests/fixtures/corpus_real/ (bytecode mainnet
per i negativi, riproduzioni compilate per i positivi) e misura recall@soglia e
FP/1000 con la macchina di `calibration_replay`.

Onesta' (ciò che questo backtest È e NON è):
  - i NEGATIVI sono bytecode on-chain reale di contratti verificati blue-chip:
    e' un test di falsi positivi sul mondo reale;
  - i POSITIVI sono riproduzioni compilate (vulnerabili per costruzione) con un
    overlay che simula i fatti che in produzione arrivano dal fork (single_tx,
    destination_controllable, moves_value). Misura che la formula+gate ordina i
    casi confermati-exploitabili sopra i contratti sani;
  - NON sostituisce un corpus di exploit storici con bytecode pre-attacco pinned
    (estensione futura: aggiungere casi `source: mainnet-archive:0x..@blockN`).

Il corpus e' dato da file committati -> il replay e' deterministico e offline.
Rigenerare/estendere il corpus: scratchpad/build_corpus.py (ha I/O di rete).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from scout.calibration_replay import Case, replay
from scout.contract.effective_risk_config import CONFIG, EffectiveRiskConfig

CORPUS_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "corpus_real"


@dataclass
class CorpusCase:
    case: Case
    tier: str
    source: str
    expect_rules: list[str]
    note: str


def load_corpus(corpus_dir: Path = CORPUS_DIR) -> list[CorpusCase]:
    manifest = json.loads((corpus_dir / "manifest.json").read_text())
    out: list[CorpusCase] = []
    for m in manifest["cases"]:
        code = (corpus_dir / m["file"]).read_text().strip()
        ovl = m.get("overlay") or {}
        case = Case(
            name=m["name"], label=m["label"], code=code, tvl_usd=float(m.get("tvl_usd") or 0),
            single_tx=ovl.get("single_tx"),
            destination_controllable=ovl.get("destination_controllable"),
            moves_value=ovl.get("moves_value"),
            value_kind=ovl.get("value_kind"),
        )
        out.append(CorpusCase(case=case, tier=m["tier"], source=m["source"],
                              expect_rules=m.get("expect_rules", []), note=m.get("note", "")))
    return out


def run(corpus: list[CorpusCase] | None = None, thresholds=(50.0, 65.0, 75.0, 85.0),
        cfg: EffectiveRiskConfig = CONFIG) -> dict:
    corpus = corpus or load_corpus()
    cases = [c.case for c in corpus]
    tier_of = {c.case.name: c.tier for c in corpus}

    sweep = []
    for t in thresholds:
        rep = replay(cases, threshold=t, cfg=cfg)
        sweep.append({"threshold": t, "recall": round(rep.recall, 3),
                      "fp": rep.fp, "fp_per_1000": round(rep.fp_per_1000, 1),
                      "n_vuln": rep.n_vuln, "n_safe": rep.n_safe})

    # dettaglio per-caso alla soglia 75 + recall per-tier
    rep75 = replay(cases, threshold=75.0, cfg=cfg)
    detail = {d["name"]: d for d in rep75.detail}
    tiers: dict[str, dict] = {}
    for c in corpus:
        if c.case.label != "vuln":
            continue
        tr = tiers.setdefault(c.tier, {"n": 0, "detected": 0})
        tr["n"] += 1
        if detail[c.case.name]["detected"]:
            tr["detected"] += 1
    for tr in tiers.values():
        tr["recall"] = round(tr["detected"] / tr["n"], 3) if tr["n"] else 0.0

    return {"sweep": sweep, "tiers": tiers, "detail": rep75.detail, "tier_of": tier_of,
            "config_version": cfg.version}


def format_report(res: dict) -> str:
    lines = ["# Backtest corpus reale — effective_risk", "",
             f"config: {res['config_version']}", "",
             "## Sweep soglia (recall su tutti i vuln, FP sui blue-chip reali)"]
    lines.append(f"{'soglia':>7} {'recall':>7} {'FP':>4} {'FP/1000':>8}  (n_vuln={res['sweep'][0]['n_vuln']} n_safe={res['sweep'][0]['n_safe']})")
    for s in res["sweep"]:
        lines.append(f"{s['threshold']:>7.0f} {s['recall']:>7.2f} {s['fp']:>4} {s['fp_per_1000']:>8.1f}")
    lines.append("")
    lines.append("## Recall per-tier @75")
    for tier, tr in sorted(res["tiers"].items()):
        lines.append(f"  {tier:10} {tr['detected']}/{tr['n']}  recall={tr['recall']:.2f}")
    lines.append("")
    lines.append("## Dettaglio @75")
    lines.append(f"  {'caso':34} {'label':5} {'tier':10} {'value':>6} {'bucket':8} {'elig':5} {'det':3}")
    for d in res["detail"]:
        tier = res["tier_of"].get(d["name"], "")
        v = f"{d['value']:.1f}" if d["value"] is not None else "-"
        lines.append(f"  {d['name']:34} {d['label']:5} {tier:10} {v:>6} {str(d['bucket']):8} "
                     f"{str(d['eligible']):5} {'YES' if d['detected'] else '.':3}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_report(run()))
