"""R11 — donation-manipulable exchange rate (inflation / Venus-style).

Scatta solo su vault/lending che derivano il prezzo delle share dal proprio saldo
on-chain. Non deve scattare su un token normale ne' su un vault che non legge
balanceOf(self)."""

from __future__ import annotations

from scout.fastpath.disasm import Disassembly, Op, PUSH1, PUSH4
from scout.fastpath.rules import ADDRESS, JUMP, SELFBALANCE, RuleContext, r11_donation_manipulable_rate

# corpo delle funzioni di tasso = [0,40): la lettura del saldo deve cadere qui dentro
VAULT_FNS = {0xC6E6F592: (0, 40), 0x01E1D114: (0, 40)}  # convertToShares + totalAssets


def _disasm(functions, ops):
    d = Disassembly(code=b"\x00" * 64)
    d.ops = ops
    d.functions = functions
    return d


def test_r11_fires_on_vault_with_balanceof_self():
    ops = [Op(5, ADDRESS, b""), Op(6, PUSH4, b"\x70\xa0\x82\x31")]
    ctx = RuleContext(disasm=_disasm(VAULT_FNS, ops), category="erc4626_vault")
    s = r11_donation_manipulable_rate(ctx)
    assert s and s.rule_id == "R11_DONATION_MANIPULABLE_RATE"
    assert s.evidence["self_balance_via"] == "balanceOf(address(this))"
    assert s.severity.value == "medium"


def test_r11_fires_on_ctoken_with_selfbalance():
    ops = [Op(5, SELFBALANCE, b"")]
    ctx = RuleContext(disasm=_disasm(VAULT_FNS, ops), category="lending_ctoken")
    s = r11_donation_manipulable_rate(ctx)
    assert s and s.evidence["self_balance_via"] == "selfbalance"


def test_r11_silent_on_plain_token():
    # legge balanceOf(self) ma NON e' un vault/lending: nessun finding
    ops = [Op(5, ADDRESS, b""), Op(6, PUSH4, b"\x70\xa0\x82\x31")]
    ctx = RuleContext(disasm=_disasm({0xA9059CBB: (0, 40)}, ops), category="erc20")
    assert r11_donation_manipulable_rate(ctx) is None


def test_r11_silent_when_rate_not_from_balance():
    # vault ma nessuna lettura del proprio saldo: niente donation vector visibile
    ctx = RuleContext(disasm=_disasm(VAULT_FNS, []), category="erc4626_vault")
    assert r11_donation_manipulable_rate(ctx) is None


def test_r11_silent_when_balance_read_outside_rate_body():
    # il saldo e' letto FUORI dal corpo della funzione di tasso (offset 100): non scatta
    ops = [Op(100, ADDRESS, b""), Op(101, PUSH4, b"\x70\xa0\x82\x31")]
    ctx = RuleContext(disasm=_disasm({0xC6E6F592: (0, 40)}, ops), category="erc4626_vault")
    assert r11_donation_manipulable_rate(ctx) is None


def test_r11_fallback_without_classification():
    # anche senza categoria, le funzioni di tasso bastano a trattarlo come vault-like
    ops = [Op(5, SELFBALANCE, b"")]
    ctx = RuleContext(disasm=_disasm(VAULT_FNS, ops))
    assert r11_donation_manipulable_rate(ctx) is not None


def _disasm_jumps(functions, ops, jumpdests, code_len=200):
    d = Disassembly(code=b"\x00" * code_len)
    d.ops = ops
    d.functions = functions
    d.jumpdests = set(jumpdests)
    return d


def test_r11_follows_internal_jump_to_balance_read():
    # il saldo NON e' nel corpo del rate ma in un blocco interno raggiunto via
    # `PUSH <jumpdest>; JUMP` (come il getCashPrior di un cToken inline): deve scattare.
    body = {0x182DF0F5: (0, 20)}  # exchangeRateStored()
    ops = [
        Op(5, PUSH1, b"\x30"),   # push target 0x30
        Op(7, JUMP, b""),        # jump interno
        Op(0x30, 0x5B, b""),     # JUMPDEST (blocco interno)
        Op(0x32, SELFBALANCE, b""),
    ]
    ctx = RuleContext(disasm=_disasm_jumps(body, ops, {0x30}), category="lending_ctoken")
    s = r11_donation_manipulable_rate(ctx)
    assert s and s.evidence["self_balance_via"] == "selfbalance"


def test_r11_silent_when_internal_block_unreachable():
    # stesso blocco con SELFBALANCE ma NESSUN salto lo raggiunge dal corpo del rate:
    # la reachability non lo include -> niente finding (nessun over-approx a tutto il bytecode).
    body = {0x182DF0F5: (0, 20)}
    ops = [
        Op(5, ADDRESS, b""),      # rumore nel corpo, nessun PUSH->JUMP interno
        Op(0x30, 0x5B, b""),      # JUMPDEST isolato
        Op(0x32, SELFBALANCE, b""),
    ]
    ctx = RuleContext(disasm=_disasm_jumps(body, ops, {0x30}), category="lending_ctoken")
    assert r11_donation_manipulable_rate(ctx) is None
