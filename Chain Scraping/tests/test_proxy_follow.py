"""Il fast-path segue il proxy fino all'IMPLEMENTAZIONE.

Sui deploy via factory si intercetta il guscio proxy (solo upgradeTo/admin); le
regole da drain (R01 initialize, R10 mint, R07 honeypot) vivono nell'implementazione.
analyze_deployment deve applicare le regole al codice dell'implementazione quando
disponibile, tenendo il proxy come indirizzo e metadato del finding.
"""

from __future__ import annotations

import scout.pipeline as P
from scout.fastpath.disasm import Disassembly, Op
from scout.fastpath.rules import SSTORE
from scout.ingest.block_reader import DeploymentRecord

# EIP-1167 minimal proxy verso un'implementazione arbitraria
_IMPL_ADDR = "1111111111111111111111111111111111111111"
_PROXY_HEX = "0x363d3d373d3d3d363d73" + _IMPL_ADDR + "5af43d82803e903d91602b57fd5bf3"
# bytecode fittizio dell'implementazione (contenuto irrilevante: il disasm e' finto)
_IMPL_HEX = "0x" + "60" * 40
_IMPL_BYTES = bytes.fromhex(_IMPL_HEX[2:])


def _fake_build(raw: bytes) -> Disassembly:
    """Guscio proxy -> upgradeTo (R06); implementazione -> initialize() che scrive
    storage senza CALLER (R01). Cosi' il test vede QUALE codice e' stato analizzato."""
    d = Disassembly(code=raw)
    if raw == _IMPL_BYTES:
        d.functions = {0x8129FC1C: (10, 20)}   # initialize()
    else:
        d.functions = {0x3659CFE6: (10, 20)}   # upgradeTo(address)
    d.ops = [Op(15, SSTORE, b"")]
    return d


class _Cfg:
    eip6780 = True
    name = "unichain"
    id = 130


class _Chain:
    cfg = _Cfg()


def _dep() -> DeploymentRecord:
    return DeploymentRecord(
        chain_id=130, address="0xproxyaddr", deployer="0xdeployer", tx_hash="0xtx",
        block_number=1, block_hash="0xblock", block_timestamp=0, tx_index=0,
    )


def test_proxy_follows_implementation(monkeypatch):
    monkeypatch.setattr(P.Disassembly, "build", staticmethod(_fake_build))
    f = P.analyze_deployment(
        _Chain(), _dep(), _PROXY_HEX, storage={}, timestamp_hex="0x0",
        tvl=None, impl_code=_IMPL_HEX,
    )
    assert f is not None
    rules = {s.rule_id for s in f.signals}
    # le regole hanno visto l'IMPLEMENTAZIONE: R01, non R06 del guscio
    assert "R01_UNPROTECTED_INIT" in rules
    assert "R06_UNPROTECTED_UPGRADE" not in rules
    # initialize non protetto SU PROXY e' critico
    r01 = next(s for s in f.signals if s.rule_id == "R01_UNPROTECTED_INIT")
    assert r01.severity.value == "critical"
    # identita' e metadato: l'indirizzo resta il proxy, il proxy e' registrato
    assert f.contract.address == "0xproxyaddr"
    assert f.contract.proxy is not None
    assert f.contract.proxy.implementation == "0x" + _IMPL_ADDR


def test_proxy_without_impl_code_analyzes_shell(monkeypatch):
    """Senza codice dell'implementazione si analizza il guscio (comportamento invariato)."""
    monkeypatch.setattr(P.Disassembly, "build", staticmethod(_fake_build))
    f = P.analyze_deployment(
        _Chain(), _dep(), _PROXY_HEX, storage={}, timestamp_hex="0x0",
        tvl=None, impl_code=None,
    )
    assert f is not None
    rules = {s.rule_id for s in f.signals}
    assert "R06_UNPROTECTED_UPGRADE" in rules
    assert "R01_UNPROTECTED_INIT" not in rules
