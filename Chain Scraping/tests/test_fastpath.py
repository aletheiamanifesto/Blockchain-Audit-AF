"""Test del fast path: ogni pezzo verificato su bytecode noto o sintetico."""

from __future__ import annotations

import pytest

from scout.contract.ids import finding_id, ulid
from scout.contract.schema import Severity, Signal
from scout.fastpath.disasm import Disassembly
from scout.fastpath.hashes import analyze_code, parse_compiler, split_metadata
from scout.fastpath.proxy import detect_proxy, eip1167_implementation
from scout.fastpath.rules import RuleContext, r01_unprotected_init, r03_delegatecall, run_rules
from scout.fastpath.score import ScoreInput, score_finding, tvl_factor

IMPL = "0x" + "11" * 20
CANONICAL_1167 = "363d3d373d3d3d363d73" + "11" * 20 + "5af43d82803e903d91602b57fd5bf3"


# ---------------------------------------------------------------- EIP-1167

def test_eip1167_canonical():
    code = bytes.fromhex(CANONICAL_1167)
    assert len(code) == 45
    assert eip1167_implementation(code) == IMPL
    info = detect_proxy(code)
    assert info is not None and info.kind == "eip1167" and info.implementation == IMPL


def test_eip1167_with_immutable_args_is_flagged_as_clone_with_args():
    code = bytes.fromhex(CANONICAL_1167) + b"\x00" * 32
    info = detect_proxy(code)
    assert info is not None and info.kind == "clone_with_args"


def test_non_proxy_code():
    assert detect_proxy(bytes.fromhex("6080604052")) is None


def test_eip1967_from_storage():
    slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    value = "0x" + "00" * 12 + "22" * 20
    info = detect_proxy(bytes.fromhex("6080604052"), {slot: value})
    assert info is not None and info.kind == "eip1967"
    assert info.implementation == "0x" + "22" * 20
    assert info.admin is None


# ------------------------------------------------------- metadata / hashing

def test_metadata_split_and_compiler():
    tail = bytes.fromhex("a164736f6c6343000818")  # {solc: 0x000818}
    code = bytes.fromhex("60806040") + tail + len(tail).to_bytes(2, "big")
    body, extracted = split_metadata(code)
    assert body == bytes.fromhex("60806040")
    assert extracted == tail + len(tail).to_bytes(2, "big")
    assert parse_compiler(extracted) == "0.8.24"


def test_skeleton_hash_ignores_metadata():
    tail_a = bytes.fromhex("a164736f6c6343000818")
    tail_b = bytes.fromhex("a16469706673582200")
    code_a = bytes.fromhex("60806040") + tail_a + len(tail_a).to_bytes(2, "big")
    code_b = bytes.fromhex("60806040") + tail_b + len(tail_b).to_bytes(2, "big")
    a, b = analyze_code(code_a), analyze_code(code_b)
    assert a.code_hash != b.code_hash
    assert a.skeleton_hash == b.skeleton_hash


def test_code_without_metadata_keeps_whole_body():
    info = analyze_code("0x6080604052")
    assert info.size == 5 and info.compiler is None


# ------------------------------------------------------------- dispatcher

def _dispatcher_code(selector: int, body: bytes, op_after_sel: int = 0x14) -> bytes:
    """PUSH1 0x80 PUSH1 0x40 MSTORE ; PUSH4 sel <EQ|GT> PUSH1 dest JUMPI ; STOP ; dest: body"""
    head = bytes.fromhex("6080604052")
    disp = b"\x63" + selector.to_bytes(4, "big") + bytes([op_after_sel]) + b"\x60\x0f" + b"\x57"
    return head + disp + b"\x00" + b"\x5b" + body


def test_selector_extraction_and_range():
    code = _dispatcher_code(0x8129FC1C, b"\x55\x00")
    d = Disassembly.build(code)
    assert 0x8129FC1C in d.functions
    start, end = d.functions[0x8129FC1C]
    assert start == 15 and end == len(code)


def test_selector_extraction_binary_search_dispatch():
    """solc >= 0.8.20 usa GT/LT nel dispatcher binario."""
    d = Disassembly.build(_dispatcher_code(0x8129FC1C, b"\x55\x00", op_after_sel=0x11))
    assert 0x8129FC1C in d.functions


def test_push_data_is_not_mistaken_for_opcode():
    """0x55 dentro un PUSH32 non e' un SSTORE."""
    code = b"\x7f" + b"\x55" * 32
    d = Disassembly.build(code)
    assert not d.has_op(0x55)
    assert len(d.ops) == 1


# ------------------------------------------------------------------ rules

def test_r01_fires_on_unprotected_init():
    ctx = RuleContext(disasm=Disassembly.build(_dispatcher_code(0x8129FC1C, b"\x55\x00")))
    sig = r01_unprotected_init(ctx)
    assert sig is not None
    assert sig.rule_id == "R01_UNPROTECTED_INIT"
    assert sig.severity == Severity.HIGH  # senza proxy
    assert sig.confidence >= 0.6


def test_r01_silent_when_caller_is_checked():
    ctx = RuleContext(disasm=Disassembly.build(_dispatcher_code(0x8129FC1C, b"\x33\x14\x55\x00")))
    assert r01_unprotected_init(ctx) is None


def test_r03_ignores_delegatecall_in_a_recognised_proxy():
    from scout.contract.schema import ProxyInfo

    proxy = ProxyInfo(kind="eip1967", implementation=IMPL, admin="0x" + "33" * 20)
    ctx = RuleContext(disasm=Disassembly.build(bytes.fromhex("60003554f4")), proxy=proxy)
    assert r03_delegatecall(ctx) is None


def test_rules_are_deterministic():
    code = _dispatcher_code(0x8129FC1C, b"\x55\xff\x00")
    first = [s.model_dump() for s in run_rules(RuleContext(disasm=Disassembly.build(code)))]
    second = [s.model_dump() for s in run_rules(RuleContext(disasm=Disassembly.build(code)))]
    assert first == second


# ------------------------------------------------------------------ score

def _sig(rule: str, sev: Severity, conf: float) -> Signal:
    return Signal(rule_id=rule, severity=sev, confidence=conf, title="t")


def test_score_end_to_end():
    s = score_finding(
        ScoreInput(
            signals=[
                _sig("R01_UNPROTECTED_INIT", Severity.CRITICAL, 0.86),
                _sig("R03_DELEGATECALL", Severity.MEDIUM, 0.50),
            ],
            tvl_usd=142_300.0,
            tvl_confidence="medium",
            age_seconds=30,
        )
    )
    # pattern = 85*0.86 + 0.25*(35*0.5) = 73.1 + 4.375 = 77.475
    # 77.475 * 1.25 (tvl 100k..1M) * 1.0 * 1.0 = 96.84
    assert s.value == 96.84
    assert s.bucket.value == "alert"
    assert [c.name for c in s.components] == [
        "pattern",
        "tvl_factor",
        "exploitability_factor",
        "freshness_factor",
        "penalties",
    ]


def test_tvl_factor_amplifies_only():
    # amplificatore >= 1.0: un contratto vuoto NON viene penalizzato
    assert tvl_factor(0) == 1.00
    assert tvl_factor(999) == 1.00
    assert tvl_factor(50_000) == 1.10
    assert tvl_factor(100_000) == 1.25
    assert tvl_factor(1_000_000) == 1.45
    assert tvl_factor(10**12) == 1.45


def test_penalties_saturate():
    s = score_finding(
        ScoreInput(
            signals=[_sig("R01_UNPROTECTED_INIT", Severity.CRITICAL, 1.0)],
            tvl_usd=0,
            tvl_confidence="none",
            family_seen_count=500,
            known_safe_implementation=True,
            age_seconds=10**9,
        )
    )
    pen = next(c for c in s.components if c.name == "penalties")
    assert pen.value == -25.0  # 10 + 15 + 5, capped a 25


def test_always_alert_override():
    s = score_finding(
        ScoreInput(
            signals=[_sig("R01_UNPROTECTED_INIT", Severity.CRITICAL, 0.75)],
            tvl_usd=5_000_000,
            tvl_confidence="high",
            age_seconds=60,
        )
    )
    assert s.value >= 55 and s.bucket.value == "alert"


def _sig_ev(rule: str, sev: Severity, conf: float, **evidence) -> Signal:
    return Signal(rule_id=rule, severity=sev, confidence=conf, title="t", evidence=evidence)


def test_declassed_takeover_does_not_floor_bucket():
    # R06 declassato (contesto UUPS) + R03: non deve finire in alert/deep solo perche'
    # e' un rule_id di takeover; scorre per valore. pattern = 35*0.55 + 0.25*(35*0.40)
    # = 19.25 + 3.5 = 22.75 -> noise.
    s = score_finding(
        ScoreInput(
            signals=[
                _sig_ev("R06_UNPROTECTED_UPGRADE", Severity.MEDIUM, 0.40, declassed=True),
                _sig("R03_DELEGATECALL", Severity.MEDIUM, 0.55),
            ],
            tvl_usd=0, tvl_confidence="none", age_seconds=30,
        )
    )
    assert s.bucket.value == "noise" and s.value < 30


def test_non_declassed_takeover_still_floors_bucket():
    # stesso R06 ma NON declassato (vero open-upgrade): il pavimento resta (>=deep).
    s = score_finding(
        ScoreInput(
            signals=[_sig("R06_UNPROTECTED_UPGRADE", Severity.CRITICAL, 0.66)],
            tvl_usd=0, tvl_confidence="none", age_seconds=30,
        )
    )
    assert s.bucket.value in ("deep", "alert")


def test_empty_but_exploitable_is_not_noise():
    # contratto ANCORA VUOTO ma scippabile (chiunque diventa owner): la pericolosita'
    # e' intrinseca -> non deve finire in NOISE solo perche' il TVL e' 0.
    s = score_finding(
        ScoreInput(
            signals=[_sig("R01_UNPROTECTED_INIT", Severity.CRITICAL, 0.62)],
            tvl_usd=0,
            tvl_confidence="none",
            age_seconds=60,
        )
    )
    assert s.bucket.value in ("deep", "alert")


# -------------------------------------------------------------------- ids

def test_finding_id_is_stable_and_case_insensitive():
    a = finding_id(8453, "0xABC0000000000000000000000000000000000001", "*")
    b = finding_id(8453, "0xabc0000000000000000000000000000000000001", "*")
    c = finding_id(1, "0xabc0000000000000000000000000000000000001", "*")
    assert a == b and a != c and a.startswith("0x") and len(a) == 34


def test_ulid_is_sortable_by_time():
    early = ulid(1_700_000_000_000)
    late = ulid(1_700_000_001_000)
    assert len(early) == 26 and early < late
