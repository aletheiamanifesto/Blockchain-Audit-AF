"""Replay di calibrazione (Step 5): recall@75 e FP/1000 sul corpus.

ATTENZIONE/onesta': il corpus e' SINTETICO e deterministico (bytecode costruiti
a mano per pattern + overlay dei campi dinamici che in produzione arrivano dal
fork). Misura che la FORMULA ordina correttamente i casi confermati-exploitabili
sopra i contratti sani; NON e' una validazione su dati reali, che richiede un
set etichettato di contratti verificati + perdite documentate.

Target MVP: recall@75 >= 0.60, FP <= 20/1000.
"""

from __future__ import annotations

from scout.calibration_replay import Case, replay

SST = b"\x55"; CAL = b"\x33"; STOP = b"\x00"; ORG = b"\x32"; DLG = b"\xf4"
ERC20 = [0xA9059CBB, 0x70A08231, 0x18160DDD, 0x095EA7B3, 0x23B872DD]
TVLS = [1_000_000, 2_500_000, 5_000_000, 12_000_000, 30_000_000, 50_000_000]


def _dispatcher(sb):
    nbranch = len(sb); head_len = nbranch * 10 + 1; pos = head_len; dests = []
    for _sel, body in sb:
        dests.append(pos); pos += 1 + len(body)
    head = b""
    for (sel, body), dest in zip(sb, dests):
        head += bytes([0x63]) + sel.to_bytes(4, "big") + bytes([0x14, 0x61]) \
            + dest.to_bytes(2, "big") + bytes([0x57])
    head += bytes([0x00])
    bodies = b"".join(bytes([0x5B]) + body for _sel, body in sb)
    return "0x" + (head + bodies).hex()


def _corpus() -> list[Case]:
    vuln: list[Case] = []
    for i in range(8):  # mint non protetto, confermato, token, finanziato
        code = _dispatcher([(0x40C10F19, SST + STOP)] + [(s, STOP) for s in ERC20])
        vuln.append(Case(f"vuln_mint_{i}", "vuln", code, tvl_usd=TVLS[i % len(TVLS)],
                         single_tx=True, destination_controllable=True))
    for i in range(4):  # upgrade non protetto, confermato, drena erc20
        code = _dispatcher([(0x3659CFE6, SST + STOP)])
        vuln.append(Case(f"vuln_upgrade_{i}", "vuln", code, tvl_usd=TVLS[(i + 3) % len(TVLS)],
                         single_tx=True, destination_controllable=True,
                         moves_value=True, value_kind="erc20"))

    safe: list[Case] = []
    for i in range(45):  # ERC20 sano: scritture CALLER-guarded -> nessuna regola
        code = _dispatcher([(0x40C10F19, CAL + SST + STOP), (0xA9059CBB, CAL + SST + STOP)]
                           + [(s, STOP) for s in ERC20[1:]])
        safe.append(Case(f"safe_erc20_{i}", "safe", code, tvl_usd=100_000,
                         single_tx=True, destination_controllable=False))
    for i in range(10):  # proxy benigno: R03 (delegatecall) ma upgrade guarded
        code = _dispatcher([(0x3659CFE6, CAL + SST + STOP), (0x5C60DA1B, DLG + STOP)])
        safe.append(Case(f"safe_proxy_{i}", "safe", code, tvl_usd=5_000_000,
                         single_tx=True, destination_controllable=False))
    for i in range(5):   # tx.origin+SSTORE benigno (R05)
        code = _dispatcher([(0x12345678, ORG + SST + STOP)] + [(s, STOP) for s in ERC20])
        safe.append(Case(f"safe_txorigin_{i}", "safe", code, tvl_usd=50_000,
                         single_tx=True, destination_controllable=False))
    return vuln + safe


def test_replay_meets_mvp_targets():
    rep = replay(_corpus(), threshold=75.0)
    assert rep.n_vuln == 12 and rep.n_safe == 60
    assert rep.recall >= 0.60, f"recall@75={rep.recall:.2f} < 0.60"
    assert rep.fp_per_1000 <= 20.0, f"FP/1000={rep.fp_per_1000:.1f} > 20"


def test_replay_is_deterministic():
    a = replay(_corpus(), threshold=75.0)
    b = replay(_corpus(), threshold=75.0)
    assert (a.tp, a.fp, a.recall, a.fp_per_1000) == (b.tp, b.fp, b.recall, b.fp_per_1000)


def test_healthy_contracts_do_not_emit_high_scores():
    """I contratti sani o non emettono finding o restano ben sotto la soglia."""
    rep = replay(_corpus(), threshold=75.0)
    safe_vals = [d["value"] for d in rep.detail if d["label"] == "safe" and d["value"] is not None]
    assert all(v < 75.0 for v in safe_vals)
