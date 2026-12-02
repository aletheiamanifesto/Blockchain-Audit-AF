"""Test del riconoscimento delle deleghe EIP-7702 (puntatore, non contratto)."""

from __future__ import annotations

from scout.fastpath.codekind import delegation_target, is_delegation
from scout.fastpath.disasm import Disassembly
from scout.fastpath.rules import RuleContext, run_rules


def test_delegation_detected_and_target_extracted():
    code = "0xef0100" + "ab" * 20
    assert delegation_target(code) == "0x" + "ab" * 20
    assert is_delegation(code)


def test_normal_contract_is_not_delegation():
    assert delegation_target("0x6080604052348015") is None
    assert not is_delegation("0x6080604052348015")


def test_empty_and_short_code_is_not_delegation():
    assert delegation_target("0x") is None
    assert delegation_target("0xef0100ab") is None  # troppo corto
    # giusta lunghezza ma prefisso sbagliato
    assert delegation_target("0x" + "ef0200" + "ab" * 20) is None


def test_delegation_would_have_produced_phantom_signals():
    """Prova del motivo: il puntatore, se disassemblato, inventa R04/R05 dai byte addr."""
    code = "0xef0100" + "11223355aabb32ccddff00112233445566778899"  # contiene 0x32 e 0xff
    d = Disassembly.build(bytes.fromhex(code[2:]))
    phantom = {s.rule_id for s in run_rules(RuleContext(disasm=d))}
    assert phantom  # senza il guard nascerebbero segnali fantasma
    # ...ma e' riconosciuto come delega, quindi il pipeline non arriva mai a disassemblarlo
    assert is_delegation(code)
