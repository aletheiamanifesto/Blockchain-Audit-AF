"""Matcher source-grade: S-R11 cToken donation + S-R10/S-R12 mint/burn non protetti.

Fixture sintetiche + il pattern cToken REALE (getCashPrior di Compound). I matcher sono
conservativi: in dubbio NON scattano (precisione > recall).
"""

from __future__ import annotations

from scout.enrich.source_rules import (
    analyze_source,
    functions,
    s_r11_ctoken_donation,
    s_r15_arbitrary_call,
    s_r16_allowance_sweeper,
    strip_comments,
)
from scout.ingest.source import SourceBundle


def _bundle(src: str) -> SourceBundle:
    return SourceBundle(address="0x0", chain_id=1, verified="match", sources={"C.sol": src})


# pattern cToken reale (Compound CErc20)
CTOKEN = """
contract CErc20 {
    address public underlying;
    function exchangeRateStored() public view returns (uint) { return exchangeRateStoredInternal(); }
    function exchangeRateStoredInternal() internal view returns (uint) {
        return getCashPrior() + totalBorrows - totalReserves;
    }
    function getCashPrior() internal view returns (uint) {
        EIP20Interface token = EIP20Interface(underlying);
        return token.balanceOf(address(this));
    }
}
"""

# burn PERICOLOSO: brucia i token di un account ARBITRARIO senza guardia
VULN_BURN = ("contract T { uint public totalSupply; mapping(address=>uint) _balances;"
             " function burn(address from, uint a) external { _balances[from] -= a; totalSupply -= a; } }")
GUARDED_BURN_MOD = ("contract T { function burn(address from, uint a) external onlyOwner { _burn(from, a); } }")
# OZ ERC20Burnable: brucia i PROPRI token -> sicuro (era il falso positivo su RubicToken)
SAFE_OWN_BURN = "contract T { function burn(uint256 a) public virtual { _burn(_msgSender(), a); } }"
# burnFrom con allowance -> protetto
BURNFROM_ALLOWANCE = ("contract T { function burnFrom(address account, uint a) public {"
                      " _spendAllowance(account, _msgSender(), a); _burn(account, a); } }")
VULN_MINT = "contract T { function mint(address to, uint a) external { _mint(to, a); } }"
GUARDED_MINT = "contract T { function mint(address to, uint a) external onlyMinter { _mint(to, a); } }"


# --- utilita' -------------------------------------------------------------- #

def test_strip_comments_removes_line_and_block():
    s = strip_comments("a // nope\n b /* x\n y */ c")
    assert "nope" not in s and "x" not in s and "a" in s and "c" in s


def test_functions_balances_braces():
    fns = functions("contract C { function f() public { if (x) { g(); } } function h() external {} }")
    names = {f.name for f in fns}
    assert names == {"f", "h"}
    f = next(x for x in fns if x.name == "f")
    assert "g();" in f.body and "external" not in f.header


def test_functions_skips_abstract_declaration():
    assert functions("interface I { function f() external; }") == []


# --- S-R11 cToken donation ------------------------------------------------- #

def test_s_r11_fires_on_real_ctoken_pattern():
    s = s_r11_ctoken_donation(_bundle(CTOKEN))
    assert s and s.rule_id == "R11_DONATION_MANIPULABLE_RATE"
    assert s.evidence["function"] == "getCashPrior"
    assert s.grade == "source" and s.confidence == 0.65


def test_s_r11_silent_without_exchange_rate():
    # legge il saldo di se' ma non e' un consumer di tasso -> niente finding
    src = ("contract V { function getCashPrior() internal view returns (uint) {"
           " return token.balanceOf(address(this)); } }")
    assert s_r11_ctoken_donation(_bundle(src)) is None


def test_s_r11_silent_when_balance_read_is_commented():
    src = CTOKEN.replace("return token.balanceOf(address(this));",
                         "// return token.balanceOf(address(this));\n return cash;")
    assert s_r11_ctoken_donation(_bundle(src)) is None


# --- S-R10 / S-R12 mint/burn non protetti ---------------------------------- #

def test_s_r12_fires_on_arbitrary_account_burn():
    sigs = analyze_source(_bundle(VULN_BURN))
    assert any(s.rule_id == "R12_UNPROTECTED_BURN" for s in sigs)


def test_s_r12_silent_with_modifier_guard():
    assert analyze_source(_bundle(GUARDED_BURN_MOD)) == []


def test_s_r12_silent_on_self_burn_erc20burnable():
    # OZ ERC20Burnable.burn(amount) brucia i propri token -> NON e' unprotected burn
    # (regressione: RubicToken veniva flaggato per l'uso di _msgSender())
    assert analyze_source(_bundle(SAFE_OWN_BURN)) == []


def test_s_r12_silent_on_burnfrom_with_allowance():
    assert analyze_source(_bundle(BURNFROM_ALLOWANCE)) == []


def test_s_r10_fires_on_unprotected_mint():
    sigs = analyze_source(_bundle(VULN_MINT))
    assert any(s.rule_id == "R10_UNPROTECTED_MINT" for s in sigs)


def test_s_r10_silent_when_guarded():
    assert analyze_source(_bundle(GUARDED_MINT)) == []


def test_analyze_source_empty_bundle():
    assert analyze_source(SourceBundle(address="0x0", chain_id=1)) == []


def test_internal_mint_not_flagged():
    # _mint interno (non esternamente richiamabile) non e' un ingresso: niente finding
    src = "contract T { function _mint(address to, uint a) internal { totalSupply += a; } }"
    assert analyze_source(_bundle(src)) == []


# --- S-R15 call esterna arbitraria (router/executor) ----------------------- #

# executor pubblico: target = parametro, calldata = parametro -> arbitrario
EXEC_PARAM = ("contract R { function exec(address to, bytes calldata data) external {"
              " (bool ok,) = to.call{value: msg.value}(data); require(ok); } }")
# executor Call3-style: target da campo calldata .target in una funzione interna
EXEC_CALL3 = ("contract R { struct C { address target; bytes callData; }"
              " function multicall(C[] calldata calls) external { _agg(calls); }"
              " function _agg(C[] calldata calls) internal { address target = calls[0].target;"
              " (bool ok,) = target.call{value: 0}(calls[0].callData); require(ok); } }")
# sendValue-like: dati VUOTI -> non invoca funzioni arbitrarie -> muto
SENDVALUE = ("contract A { function sendValue(address recipient, uint256 amount) internal {"
             ' (bool ok,) = recipient.call{value: amount}(""); require(ok); } }')
# target FISSO (variabile di stato) -> non arbitrario -> muto
FIXED_TARGET = ("contract F { address router;"
                " function poke(bytes calldata data) external { (bool ok,) = router.call(data); require(ok); } }")


def test_s_r15_fires_on_external_param_executor():
    s = s_r15_arbitrary_call(_bundle(EXEC_PARAM))
    assert s and s.rule_id == "R15_ARBITRARY_EXTERNAL_CALL"
    assert s.evidence["target"] == "to" and s.evidence["function"] == "exec"


def test_s_r15_fires_on_call3_target_field():
    s = s_r15_arbitrary_call(_bundle(EXEC_CALL3))
    assert s and s.evidence["target"] == "target"


def test_s_r15_silent_on_empty_data_sendvalue():
    assert s_r15_arbitrary_call(_bundle(SENDVALUE)) is None


def test_s_r15_silent_on_fixed_state_target():
    # router.call(data): target e' una variabile di stato, non controllata dal chiamante
    assert s_r15_arbitrary_call(_bundle(FIXED_TARGET)) is None


# --- S-R16 allowance sweeper (spender drenabile) --------------------------- #

# PERICOLOSO: transferFrom su `from` arbitrario, nessuna guardia -> chiunque drena chi ha approvato
SWEEPER = ("contract S { function pull(address from, address to, uint a) external {"
           " token.transferFrom(from, to, a); } }")
# sicuro: tira i PROPRI token (from = msg.sender) -> normale per un router
SAFE_SELF_PULL = ("contract R { function deposit(uint a) external {"
                  " token.transferFrom(msg.sender, address(this), a); } }")
# sicuro: muove i fondi del CONTRATTO (from = address(this)), non di una vittima
SAFE_THIS_PULL = ("contract R { function sweep(address to, uint a) external {"
                  " token.transferFrom(address(this), to, a); } }")
# protetto da modificatore
GUARDED_SWEEP = ("contract S { function pull(address from, address to, uint a) external onlyOwner {"
                 " token.transferFrom(from, to, a); } }")
# validato via FIRMA (permit/EIP-2612 style): from autorizzato dalla firma -> non e' uno sweeper
SIG_SWEEP = ("contract P { function pullWithSig(address from, address to, uint a, bytes sig) external {"
             " require(ecrecover(hash, v, r, s) == from); token.transferFrom(from, to, a); } }")
# ERC721 safeTransferFrom su from arbitrario -> stesso sweeper
NFT_SWEEPER = ("contract N { function grab(address from, address to, uint id) external {"
               " nft.safeTransferFrom(from, to, id); } }")


def test_s_r16_fires_on_arbitrary_from_transferfrom():
    s = s_r16_allowance_sweeper(_bundle(SWEEPER))
    assert s and s.rule_id == "R16_ALLOWANCE_SWEEP" and s.severity == "high"
    assert s.evidence["from"] == "from" and s.evidence["function"] == "pull"


def test_s_r16_fires_on_nft_safetransferfrom():
    s = s_r16_allowance_sweeper(_bundle(NFT_SWEEPER))
    assert s and s.rule_id == "R16_ALLOWANCE_SWEEP"


def test_s_r16_silent_on_self_pull():
    assert s_r16_allowance_sweeper(_bundle(SAFE_SELF_PULL)) is None


def test_s_r16_silent_on_contract_funds():
    assert s_r16_allowance_sweeper(_bundle(SAFE_THIS_PULL)) is None


def test_s_r16_silent_when_guarded():
    assert s_r16_allowance_sweeper(_bundle(GUARDED_SWEEP)) is None


def test_s_r16_silent_with_signature_check():
    # from validato da una firma (Permit2/EIP-2612): non e' uno sweeper aperto
    assert s_r16_allowance_sweeper(_bundle(SIG_SWEEP)) is None


def test_s_r16_in_analyze_source():
    sigs = analyze_source(_bundle(SWEEPER))
    assert any(s.rule_id == "R16_ALLOWANCE_SWEEP" for s in sigs)


def test_s_r16_bridges_to_router_invariant():
    from scout.fastpath.invariants import invariants_confirming
    invs = invariants_confirming("R16_ALLOWANCE_SWEEP")
    assert any(i.id == "INV-ROUTER-NO-STANDING-FUNDS" for i in invs)
