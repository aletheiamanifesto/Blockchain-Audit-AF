"""Indicizzatore di esposizione da allowance: le trappole, testate sul puro.

Il log serve SOLO a scoprire le coppie; il valore vivo viene dalla lettura fresca di
allowance(). Qui verifichiamo decode, dedup, costruzione delle call e riconciliazione
(partial/revoca/consumata/honeypot/permit2-scaduto), piu' il join col rischio.
"""

from __future__ import annotations

from scout.enrich.allowance import (
    PERMIT2,
    TOPIC_APPROVAL_FOR_ALL,
    TOPIC_ERC20_APPROVAL,
    TOPIC_PERMIT2_APPROVAL,
    ApprovalEvent,
    build_report,
    candidates_for_spender,
    decode_approval_log,
    join_findings,
    reconcile,
    verify_calls,
)

OWNER = "0x1111111111111111111111111111111111111111"
OWNER2 = "0x2222222222222222222222222222222222222222"
SPENDER = "0xabababababababababababababababababababab"
TOKEN = "0xcccccccccccccccccccccccccccccccccccccccc"


def _topic(addr: str) -> str:
    return "0x" + addr.lower().removeprefix("0x").rjust(64, "0")


def _w(*vals: int) -> str:
    return "0x" + "".join(f"{v & ((1 << 256) - 1):064x}" for v in vals)


# --- decode (per forma) ---------------------------------------------------- #

def test_decode_erc20_approval():
    log = {"address": TOKEN, "topics": [TOPIC_ERC20_APPROVAL, _topic(OWNER), _topic(SPENDER)],
           "data": _w(500), "blockNumber": "0x10"}
    ev = decode_approval_log(log)
    assert ev and ev.kind == "erc20"
    assert ev.owner == OWNER and ev.spender == SPENDER and ev.token == TOKEN
    assert ev.log_value == 500 and ev.block == 16


def test_decode_skips_erc721_single_token():
    # ERC721 Approval(owner, approved, tokenId) -> 4 topic, tokenId indicizzato -> fuori ambito
    log = {"address": TOKEN,
           "topics": [TOPIC_ERC20_APPROVAL, _topic(OWNER), _topic(SPENDER), _w(7)], "data": "0x"}
    assert decode_approval_log(log) is None


def test_decode_approval_for_all():
    log = {"address": TOKEN, "topics": [TOPIC_APPROVAL_FOR_ALL, _topic(OWNER), _topic(SPENDER)],
           "data": _w(1), "blockNumber": "0x1"}
    ev = decode_approval_log(log)
    assert ev and ev.kind == "operator" and ev.log_value == 1


def test_decode_permit2():
    # topic[2] = token, topic[3] = spender; data = amount, expiration
    log = {"address": PERMIT2,
           "topics": [TOPIC_PERMIT2_APPROVAL, _topic(OWNER), _topic(TOKEN), _topic(SPENDER)],
           "data": _w(1000, 2_000_000_000), "blockNumber": "0x5"}
    ev = decode_approval_log(log)
    assert ev and ev.kind == "permit2" and ev.token == TOKEN and ev.spender == SPENDER
    assert ev.log_value == 1000 and ev.expiration == 2_000_000_000


def test_decode_unknown_topic_is_none():
    assert decode_approval_log({"topics": ["0xdeadbeef"], "data": "0x"}) is None
    assert decode_approval_log({"topics": [], "data": "0x"}) is None


# --- dedup / filtro -------------------------------------------------------- #

def test_candidates_dedup_latest_wins_and_filters_spender():
    evs = [
        ApprovalEvent("erc20", OWNER, TOKEN, SPENDER, log_value=100, block=1),
        ApprovalEvent("erc20", OWNER, TOKEN, SPENDER, log_value=0, block=5),   # revoca piu' recente
        ApprovalEvent("erc20", OWNER2, TOKEN, "0xdddddddddddddddddddddddddddddddddddddddd", block=3),  # altro spender
    ]
    cands = candidates_for_spender(evs, SPENDER)
    assert len(cands) == 1  # una sola coppia (owner,token) per lo spender giusto
    assert cands[0].owner == OWNER and cands[0].block == 5  # tiene il piu' recente


# --- costruzione call di verifica ------------------------------------------ #

def test_verify_calls_build_correct_targets_and_selectors():
    cands = [
        ApprovalEvent("erc20", OWNER, TOKEN, SPENDER),
        ApprovalEvent("operator", OWNER, TOKEN, SPENDER),
        ApprovalEvent("permit2", OWNER, TOKEN, SPENDER),
    ]
    calls = verify_calls(cands, SPENDER)
    assert calls[0][1][0]["to"] == TOKEN
    assert calls[0][1][0]["data"].startswith("0xdd62ed3e")       # allowance(address,address)
    assert calls[1][1][0]["data"].startswith("0xe985e9c5")       # isApprovedForAll
    assert calls[2][1][0]["to"] == PERMIT2
    assert calls[2][1][0]["data"].startswith("0x927da105")       # Permit2.allowance(3 arg)
    # owner e spender compaiono negli argomenti della erc20 allowance()
    assert OWNER.removeprefix("0x") in calls[0][1][0]["data"]
    assert SPENDER.removeprefix("0x") in calls[0][1][0]["data"]
    # permit2: anche il token e' un argomento
    assert TOKEN.removeprefix("0x") in calls[2][1][0]["data"]


# --- riconciliazione: le trappole di valore -------------------------------- #

def test_reconcile_erc20_fresh_read_overrides_stale_log():
    # il log diceva 100 ma la lettura fresca dice 0 (consumata/revocata) -> non esposto
    cands = [ApprovalEvent("erc20", OWNER, TOKEN, SPENDER, log_value=100)]
    exp, unver, expired = reconcile(cands, [_w(0)], SPENDER)
    assert exp == [] and unver == 0 and expired == 0


def test_reconcile_erc20_partial_live_amount():
    cands = [ApprovalEvent("erc20", OWNER, TOKEN, SPENDER, log_value=10**30)]
    exp, _, _ = reconcile(cands, [_w(250)], SPENDER)  # allowance parziale rimasta
    assert len(exp) == 1 and exp[0].amount == 250 and not exp[0].unlimited


def test_reconcile_erc20_unlimited_flag():
    cands = [ApprovalEvent("erc20", OWNER, TOKEN, SPENDER)]
    exp, _, _ = reconcile(cands, [_w((1 << 256) - 1)], SPENDER)
    assert len(exp) == 1 and exp[0].unlimited


def test_reconcile_operator_true_false():
    cands = [ApprovalEvent("operator", OWNER, TOKEN, SPENDER),
             ApprovalEvent("operator", OWNER2, TOKEN, SPENDER)]
    exp, unver, _ = reconcile(cands, [_w(1), _w(0)], SPENDER)
    assert len(exp) == 1 and exp[0].owner == OWNER and exp[0].amount == -1 and exp[0].unlimited
    assert unver == 0  # isApprovedForAll=false NON e' "non verificabile": e' verificato a false


def test_reconcile_honeypot_revert_is_unverifiable_not_counted():
    # la call reverte (res None) -> approval falso/honeypot: NON contato come esposto
    cands = [ApprovalEvent("erc20", OWNER, TOKEN, SPENDER, log_value=999)]
    exp, unver, _ = reconcile(cands, [None], SPENDER)
    assert exp == [] and unver == 1


def test_reconcile_permit2_live_vs_expired():
    now = 1_000_000
    cands = [
        ApprovalEvent("permit2", OWNER, TOKEN, SPENDER),    # vivo
        ApprovalEvent("permit2", OWNER2, TOKEN, SPENDER),   # scaduto
    ]
    results = [_w(5000, now + 10_000), _w(5000, now - 1)]
    exp, unver, expired = reconcile(cands, results, SPENDER, now_ts=now)
    assert len(exp) == 1 and exp[0].owner == OWNER and exp[0].expiration == now + 10_000
    assert expired == 1 and unver == 0


def test_reconcile_permit2_zero_amount_dropped():
    cands = [ApprovalEvent("permit2", OWNER, TOKEN, SPENDER)]
    exp, _, expired = reconcile(cands, [_w(0, 9_999_999_999)], SPENDER, now_ts=1)
    assert exp == [] and expired == 0  # amount 0 non e' "scaduto", semplicemente non esposto


# --- join col rischio ------------------------------------------------------ #

def _report(exposures, gaps=None):
    return build_report(SPENDER, 1, 0, 100, exposures, unverifiable=0,
                        expired_permit2=0, gaps=gaps or [])


def test_join_empty_surface_is_low_even_if_flagged():
    rep = join_findings(_report([]), ["R16_ALLOWANCE_SWEEP"])
    assert rep.risk == "low"  # spender drenabile ma nessuna vittima esposta
    assert any("nessuna allowance viva" in r for r in rep.risk_reasons)


def test_join_flagged_with_unlimited_is_critical():
    from scout.enrich.allowance import Exposure
    exp = [Exposure("erc20", OWNER, TOKEN, SPENDER, amount=(1 << 256) - 1, unlimited=True)]
    rep = join_findings(_report(exp), ["R16_ALLOWANCE_SWEEP"])
    assert rep.risk == "critical" and rep.victims == 1 and rep.unlimited_count == 1


def test_join_unflagged_bounded_is_low():
    from scout.enrich.allowance import Exposure
    exp = [Exposure("erc20", OWNER, TOKEN, SPENDER, amount=5, unlimited=False)]
    rep = join_findings(_report(exp), [])
    assert rep.risk == "low"


def test_report_has_caveats_and_coverage_note():
    rep = _report([])
    assert any("blacklist" in c.lower() for c in rep.caveats)
    assert any("fee-on-transfer" in c.lower() or "rebasing" in c.lower() for c in rep.caveats)
    assert any("upgradeable" in c.lower() for c in rep.caveats)
    assert "eip-2612" in rep.coverage_note.lower()


def test_report_partial_scan_flags_floor():
    from scout.enrich.allowance import Exposure
    exp = [Exposure("erc20", OWNER, TOKEN, SPENDER, amount=5, unlimited=False)]
    rep = join_findings(_report(exp, gaps=[(10, 10)]), ["R16_ALLOWANCE_SWEEP"])
    assert not rep.scanned_ok
    assert any("floor" in r.lower() or "parziale" in r.lower() for r in rep.risk_reasons)
