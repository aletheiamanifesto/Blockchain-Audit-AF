"""Test delle regole di attaccabilità: upgrade/selfdestruct/mint non protetti.

La pericolosità è "come il contratto può essere modificato o attaccato": queste
regole scattano quando una funzione sensibile non legge CALLER (nessun controllo
d'accesso) nel proprio corpo.
"""

from __future__ import annotations

from scout.fastpath.disasm import Disassembly, Op
from scout.fastpath.rules import (
    CALLER, SELFDESTRUCT, SSTORE,
    RuleContext,
    r06_unprotected_upgrade,
    r08_unprotected_selfdestruct,
    r10_unprotected_mint,
)


def _disasm(functions: dict[int, tuple[int, int]], ops: list[Op]) -> Disassembly:
    d = Disassembly(code=b"\x00" * 64)
    d.ops = ops
    d.functions = functions
    return d


def _ctx(functions, ops, verified=False) -> RuleContext:
    return RuleContext(disasm=_disasm(functions, ops), verified=verified)


# --- R06 upgrade non protetto --------------------------------------------------
def test_r06_fires_without_caller():
    ctx = _ctx({0x3659CFE6: (10, 20)}, [Op(15, SSTORE, b"")])  # upgradeTo, nessun CALLER
    s = r06_unprotected_upgrade(ctx)
    assert s and s.rule_id == "R06_UNPROTECTED_UPGRADE" and s.severity.value == "critical"


def test_r06_silent_when_caller_checked():
    ctx = _ctx({0x3659CFE6: (10, 20)}, [Op(12, CALLER, b""), Op(15, SSTORE, b"")])
    assert r06_unprotected_upgrade(ctx) is None


# --- R08 selfdestruct non protetto ---------------------------------------------
def test_r08_fires_without_caller():
    ctx = _ctx({0xDEADBEEF: (10, 20)}, [Op(15, SELFDESTRUCT, b"")])
    s = r08_unprotected_selfdestruct(ctx)
    assert s and s.rule_id == "R08_UNPROTECTED_SELFDESTRUCT"


def test_r08_silent_when_caller_checked():
    ctx = _ctx({0xDEADBEEF: (10, 20)}, [Op(12, CALLER, b""), Op(16, SELFDESTRUCT, b"")])
    assert r08_unprotected_selfdestruct(ctx) is None


# --- R10 mint non protetto -----------------------------------------------------
def test_r10_fires_without_caller():
    ctx = _ctx({0x40C10F19: (10, 20)}, [Op(15, SSTORE, b"")])  # mint(address,uint256), scrive stato
    s = r10_unprotected_mint(ctx)
    assert s and s.rule_id == "R10_UNPROTECTED_MINT"


def test_r10_silent_when_caller_checked():
    ctx = _ctx({0x40C10F19: (10, 20)}, [Op(12, CALLER, b""), Op(15, SSTORE, b"")])
    assert r10_unprotected_mint(ctx) is None
