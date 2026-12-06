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
    r01_unprotected_init,
    r06_unprotected_upgrade,
    r08_unprotected_selfdestruct,
    r10_unprotected_mint,
)

_PROXIABLE = 0x52D1902D  # proxiableUUID(): firma UUPS/ERC-1822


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


# --- declass UUPS: proxiableUUID presente => guard _authorizeUpgrade fattorizzato ---
def test_r06_declassed_in_uups_context():
    # upgradeToAndCall senza CALLER MA con proxiableUUID() nella function table:
    # e' il pattern UUPS standard (guard fuori dal range shallow) -> declassato.
    ctx = _ctx({0x4F1EF286: (10, 20), _PROXIABLE: (30, 40)}, [Op(15, SSTORE, b"")])
    s = r06_unprotected_upgrade(ctx)
    assert s and s.rule_id == "R06_UNPROTECTED_UPGRADE"
    assert s.severity.value == "medium"              # non piu' critical
    assert s.confidence == 0.40
    assert s.evidence["declassed"] is True and s.evidence["uups_context"] is True


def test_r06_not_declassed_without_proxiable():
    # stesso upgrade ma SENZA proxiableUUID (vero open-upgrade, es. corpus): resta critical
    ctx = _ctx({0x4F1EF286: (10, 20)}, [Op(15, SSTORE, b"")])
    s = r06_unprotected_upgrade(ctx)
    assert s and s.severity.value == "critical" and not s.evidence.get("declassed")


def test_r01_declassed_in_uups_context():
    ctx = _ctx({0x8129FC1C: (10, 20), _PROXIABLE: (30, 40)}, [Op(15, SSTORE, b"")])
    s = r01_unprotected_init(ctx)
    assert s and s.rule_id == "R01_UNPROTECTED_INIT"
    assert s.severity.value == "medium" and s.confidence == 0.40
    assert s.evidence["declassed"] is True


def test_r01_not_declassed_without_proxiable():
    # initialize() che scrive stato senza CALLER e senza firma UUPS: vero open-init
    ctx = _ctx({0x8129FC1C: (10, 20)}, [Op(15, SSTORE, b"")])
    s = r01_unprotected_init(ctx)
    assert s and s.severity.value in ("high", "critical") and not s.evidence.get("declassed")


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
