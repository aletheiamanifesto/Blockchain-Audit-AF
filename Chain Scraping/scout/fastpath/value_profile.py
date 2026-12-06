"""Value-profile: cosa il contratto *sa fare col valore*, dedotto dal bytecode.

Il potenziale di essere un bersaglio non dipende dai soldi presenti, ma da cosa il
codice e' PROGETTATO per fare: custodire fondi, muoverli, mintare, scambiare. Un
vault vuoto ma fatto per ricevere depositi e' gia' un bersaglio; un contratto di
pura logica senza funzioni di valore, molto meno.

Deterministico: guarda i selettori di funzione presenti nel dispatcher (stesso
bytecode => stesso value-profile). E' un AMPLIFICATORE di priorita' (>= 1.0), mai una
penalita': affianca il TVL reale come proxy d'impatto, da usare col massimo dei due.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scout.fastpath.disasm import Disassembly

# --- selettori noti (funzione -> cosa implica) ---------------------------------
ERC20 = {
    0xA9059CBB: "transfer", 0x23B872DD: "transferFrom", 0x095EA7B3: "approve",
    0x70A08231: "balanceOf", 0x18160DDD: "totalSupply", 0xDD62ED3E: "allowance",
}
NFT = {
    0x6352211E: "ownerOf", 0x42842E0E: "safeTransferFrom", 0xB88D4FDE: "safeTransferFrom",
    0xA22CB465: "setApprovalForAll", 0x081812FC: "getApproved",
}
# puo' CUSTODIRE valore (riceve depositi / e' un vault)
CUSTODY = {
    0xD0E30DB0: "deposit()", 0xB6B55F25: "deposit(uint256)", 0x6E553F65: "deposit(uint256,address)",
    0x47E7EF24: "deposit(address,uint256)",
}
# puo' MUOVERE / DRENARE / MINTARE valore
MOVERS = {
    0x2E1A7D4D: "withdraw(uint256)", 0x3CCFD60B: "withdraw()", 0xB460AF94: "withdraw(uint256,address,address)",
    0x69328DEC: "withdraw(address,uint256,address)",
    0x40C10F19: "mint(address,uint256)", 0xA0712D68: "mint(uint256)", 0x1249C58B: "mint()",
    0x94BF804D: "mint(uint256,address)",
    0xBA087652: "redeem(uint256,address,address)", 0xDB006A75: "redeem(uint256)",
}
# pattern DeFi (dex/lending/flashloan): alto potenziale
DEFI = {
    0x022C0D9F: "swap", 0x128ACB08: "swap(v3)", 0x38ED1739: "swapExactTokensForTokens",
    0x7FF36AB5: "swapExactETHForTokens", 0xAB9C4B5D: "flashLoan", 0x5CFFE9DE: "flashLoan",
    0xC5EBEAEC: "borrow", 0x573ADE81: "repay", 0xE8EDA9DF: "deposit(aave)",
}


@dataclass(frozen=True)
class ValueProfile:
    factor: float                      # amplificatore >= 1.0
    labels: tuple[str, ...] = ()        # etichette leggibili (token, custodia, ...)

    @property
    def summary(self) -> str:
        return ", ".join(self.labels) if self.labels else "nessuna capacita' di valore"


def _present(selectors: set[int], table: dict[int, str]) -> list[str]:
    return [name for sel, name in table.items() if sel in selectors]


def detect_value_profile(disasm: Disassembly) -> ValueProfile:
    sels = set(disasm.functions)
    labels: list[str] = []
    factor = 1.0

    is_token = len(_present(sels, ERC20)) >= 2      # >=2 per ridurre i falsi positivi
    is_nft = len(_present(sels, NFT)) >= 2
    custody = _present(sels, CUSTODY)
    movers = _present(sels, MOVERS)
    defi = _present(sels, DEFI)

    if is_token or is_nft:
        factor = max(factor, 1.15)
        labels.append("token" if is_token else "nft")
    if custody:
        factor = max(factor, 1.20)
        labels.append("custodisce-valore")
    if movers:
        factor = max(factor, 1.30)
        labels.append("muove/minta-valore")
    if defi:
        factor = max(factor, 1.40)
        labels.append("defi")

    return ValueProfile(factor=round(min(factor, 1.45), 2), labels=tuple(labels))
