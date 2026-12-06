"""Matcher *source-grade* sul Solidity verificato (via source ingestion).

Chiudono i buchi di recall che il fast-path bytecode **non** vede per il limite del
CFG shallow-range (logica fattorizzata fuori dal range del selettore via jump-table):
  - S-R11: tasso derivato dal saldo on-chain in modo CROSS-FUNCTION (cToken: il saldo
    e' letto in `getCashPrior()`, non nella funzione di tasso) — il caso che il bytecode manca.
  - S-R10/S-R12: mint/burn che cambiano la supply senza access control, anche quando
    l'SSTORE e' in una funzione interna fattorizzata.

Onesta': NON e' un analizzatore generale ne' un AST-walker. Sono matcher MIRATI su
pattern noti, su source-text ripulito dai commenti, volutamente CONSERVATIVI (in dubbio
non scattano: preferiscono la precisione). Sono *source-grade* (confidence > del bytecode
WATCH) ma restano segnali di routing: il verdetto arriva dal deep stage su fork. Girano
solo quando il source verificato e' disponibile.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from scout.ingest.source import SourceBundle

# modificatori/guardie che indicano una funzione PROTETTA (in dubbio -> protetta)
_GUARD_MODIFIERS = re.compile(
    r"\b(only[A-Z]\w*|onlyRole|onlyOwner|onlyAdmin|onlyMinter|onlyGovernance|requiresAuth|auth)\b"
)
# guardia nel CORPO: un controllo di AUTORIZZAZIONE (non il semplice uso di msg.sender come
# destinatario, es. _mint(msg.sender,...), che NON protegge nulla).
_GUARD_BODY = re.compile(
    r"(_checkRole|hasRole|_checkOwner|_onlyOwner|AccessControl|_authorize|"
    r"require\s*\([^;]*\b(?:msg\.sender|_msgSender\s*\(\s*\)|owner)\b|"
    r"_spendAllowance|allowance\s*\()"
)
# riferimento al chiamante (OZ _msgSender() o msg.sender)
_CALLER_REF = re.compile(r"(_msgSender\s*\(\s*\)|msg\.sender)")
# parametro di tipo address nell'header
_ADDR_PARAM = re.compile(r"\baddress\b(?:\s+(?:payable|calldata|memory))?\s+([A-Za-z_]\w*)")
_SUPPLY_WRITE = re.compile(
    r"(totalSupply\s*[-+]?=|_mint\s*\(|_burn\s*\(|_update\s*\(|"
    r"balances?\s*\[[^\]]+\]\s*[-+]?=|_balances\s*\[[^\]]+\]\s*[-+]?=)"
)
_SELF_BALANCE_READ = re.compile(r"\.balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)")
# chiamata esterna di basso livello: <id>.call( oppure <id>.call{...}(
_LOWLEVEL_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\.call\s*[({]")
# transferFrom/safeTransferFrom: cattura il primo argomento `from`
_TRANSFER_FROM = re.compile(r"\b(?:safeT|t)ransferFrom\s*\(\s*([^,]+?)\s*,")
# guardia basata su FIRMA (permit/signature): valida il `from` fuori dai pattern di _GUARD_BODY;
# in presenza di questa, in dubbio -> protetta (conservativo, evita FP su Permit2/EIP-2612).
_SIG_GUARD = re.compile(
    r"\b(ecrecover|permit\w*|_?verif\w*|SignatureChecker|isValidSignature|_checkSignature|"
    r"DOMAIN_SEPARATOR|_useNonce)\b"
)
# nomi di parametro di una funzione, dall'header (best-effort)
_PARAM_NAME = re.compile(r"\b(?:address|bytes(?:\d+)?|Call\w*|address\s+payable)\b[^,()]*?\b([a-z]\w*)\s*(?=,|\))")


@dataclass
class SourceSignal:
    rule_id: str
    severity: str
    confidence: float
    title: str
    grade: str = "source"
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id, "severity": self.severity, "confidence": self.confidence,
            "title": self.title, "grade": self.grade, "evidence": self.evidence,
        }


def strip_comments(sol: str) -> str:
    """Rimuove commenti di linea e di blocco (best-effort, non tocca il resto)."""
    sol = re.sub(r"/\*.*?\*/", " ", sol, flags=re.S)
    sol = re.sub(r"//[^\n]*", " ", sol)
    return sol


@dataclass
class _Func:
    name: str
    header: str   # da `function` fino a `{`
    body: str     # tra le graffe bilanciate


def functions(sol: str) -> list[_Func]:
    """Estrae (name, header, body) di ogni funzione, con bilanciamento delle graffe."""
    out: list[_Func] = []
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", sol):
        name = m.group(1)
        # trova la `{` di apertura del corpo (dopo la firma; salta le funzioni astratte ';')
        i = sol.find("{", m.end())
        semi = sol.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue  # dichiarazione senza corpo (interface/abstract)
        header = sol[m.start():i]
        depth, j = 0, i
        while j < len(sol):
            if sol[j] == "{":
                depth += 1
            elif sol[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append(_Func(name=name, header=header, body=sol[i + 1:j]))
    return out


def _is_externally_callable(header: str) -> bool:
    return bool(re.search(r"\b(external|public)\b", header))


def _is_guarded(header: str, body: str) -> bool:
    return bool(_GUARD_MODIFIERS.search(header) or _GUARD_BODY.search(body))


def s_r11_ctoken_donation(bundle: SourceBundle) -> SourceSignal | None:
    """cToken-style: tasso di cambio derivato dal saldo on-chain letto CROSS-FUNCTION."""
    sol = strip_comments(bundle.source_text)
    if "exchangeRateStored" not in sol:
        return None
    for f in functions(sol):
        if f.name.startswith("getCash") and _SELF_BALANCE_READ.search(f.body):
            return SourceSignal(
                rule_id="R11_DONATION_MANIPULABLE_RATE", severity="medium", confidence=0.65,
                title="tasso derivato dal saldo on-chain (cToken, cross-function via getCash*)",
                evidence={"function": f.name, "reads": "balanceOf(address(this))",
                          "note": "struttura donation-manipolabile; verdetto su fork (supply floor?)"},
            )
    return None


def _burns_only_caller(header: str, body: str) -> bool:
    """True se il burn colpisce i token DEL CHIAMANTE (sicuro: OZ ERC20Burnable.burn).

    Caso tipico: nessun parametro `address` di destinazione, oppure `_burn(_msgSender(),..)`.
    `burnFrom(address,uint)` ha un address target -> NON e' "solo il chiamante".
    """
    addr_params = set(_ADDR_PARAM.findall(header))
    if not addr_params:
        return True  # nessun bersaglio arbitrario: brucia i propri token
    # c'e' un address param: e' usato come bersaglio del burn?  se il burn e' su _msgSender()/
    # msg.sender esplicitamente, e' comunque il chiamante
    m = re.search(r"_burn\s*\(\s*([^,]+),", body)
    if m and _CALLER_REF.search(m.group(1)):
        return True
    return False


def _supply_change_signals(bundle: SourceBundle) -> list[SourceSignal]:
    """mint/burn esternamente richiamabili che cambiano la supply SENZA guardia.

    Asimmetria onesta:
      - MINT non protetto e' pericoloso SEMPRE (token gratis a chiunque, anche a se stessi).
      - BURN non protetto e' pericoloso solo se colpisce un account ARBITRARIO
        (`burn(address,uint)`); bruciare i PROPRI token (OZ `ERC20Burnable.burn`) e' sicuro.
    """
    sol = strip_comments(bundle.source_text)
    out: list[SourceSignal] = []
    seen: set[str] = set()
    for f in functions(sol):
        low = f.name.lower()
        is_mint = low.startswith("mint")
        is_burn = low.startswith("burn")
        if not (is_mint or is_burn):
            continue
        if not _is_externally_callable(f.header):
            continue
        if not _SUPPLY_WRITE.search(f.body):
            continue
        if _is_guarded(f.header, f.body):
            continue  # protetta (modificatore o require di autorizzazione / allowance)
        if is_burn and _burns_only_caller(f.header, f.body):
            continue  # brucia i propri token -> sicuro
        rule = "R10_UNPROTECTED_MINT" if is_mint else "R12_UNPROTECTED_BURN"
        if rule in seen:
            continue
        seen.add(rule)
        what = "mint" if is_mint else "burn di un account arbitrario"
        out.append(SourceSignal(
            rule_id=rule, severity="high", confidence=0.6,
            title=f"{what} non protetto (cambia la supply, nessuna guardia)",
            evidence={"function": f.name,
                      "note": "nessun modificatore only*/ruolo ne' require di autorizzazione/allowance"},
        ))
    return out


def _params_of(header: str) -> set[str]:
    """Nomi dei parametri dall'header (best-effort)."""
    inner = header[header.find("(") + 1: header.rfind(")")] if "(" in header else ""
    return set(_PARAM_NAME.findall(inner))


def _call_data_arg(body: str, call_pos: int) -> str | None:
    """Estrae l'argomento `data` di un `<t>.call{...}(<data>)` a partire da `.call`.

    Ritorna la stringa degli argomenti (graffe di value/gas escluse), o None se malformato.
    """
    i = body.find(".call", call_pos)
    if i < 0:
        return None
    j = i + len(".call")
    while j < len(body) and body[j].isspace():
        j += 1
    if j < len(body) and body[j] == "{":           # blocco {value:..., gas:...}
        depth = 0
        while j < len(body):
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        while j < len(body) and body[j].isspace():
            j += 1
    if j >= len(body) or body[j] != "(":           # argomenti della call
        return None
    depth, k = 0, j
    while k < len(body):
        if body[k] == "(":
            depth += 1
        elif body[k] == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    return body[j + 1:k]


def _is_empty_data(arg: str) -> bool:
    a = arg.strip()
    return a in ("", '""', "''", 'bytes("")', "hex''", 'hex""')


def s_r15_arbitrary_call(bundle: SourceBundle) -> SourceSignal | None:
    """Router/executor: `.call` di basso livello su un target CONTROLLATO dal chiamante,
    con **calldata non vuota** (si puo' invocare qualsiasi funzione: superficie da drain).

    Scatta se `<t>.call{...}(<data>)` con `<data>` non vuota e:
      - `<t>` e' un parametro di una funzione external/public, oppure
      - `<t>` deriva da un campo calldata `.target` (firma Call3/executor).
    Esclude di proposito gli helper di libreria tipo OZ `Address.sendValue`
    (`recipient.call{value}("")`, dati vuoti) e i target fissi (variabili di stato).
    """
    sol = strip_comments(bundle.source_text)
    for f in functions(sol):
        params = _params_of(f.header)
        external = _is_externally_callable(f.header)
        for m in _LOWLEVEL_CALL.finditer(f.body):
            t = m.group(1)
            if t in ("this", "address"):
                continue
            data = _call_data_arg(f.body, m.start())
            if data is None or _is_empty_data(data):
                continue  # value-only (sendValue-like): non invoca funzioni arbitrarie
            target_from_calldata = False
            controllable = t in params and external
            if not controllable:
                asg = re.search(rf"\b{re.escape(t)}\s*=\s*([^;]+);", f.body)
                if asg:
                    rhs = asg.group(1)
                    target_from_calldata = ".target" in rhs
                    if target_from_calldata or (
                        external and (re.search(r"\[\s*\w+\s*\]", rhs)
                                      or any(p in re.findall(r"[A-Za-z_]\w*", rhs) for p in params))
                    ):
                        controllable = True
            if controllable or target_from_calldata:
                return SourceSignal(
                    rule_id="R15_ARBITRARY_EXTERNAL_CALL", severity="medium", confidence=0.6,
                    title="call esterna di basso livello con target e calldata controllati (router/executor)",
                    evidence={"function": f.name, "target": t,
                              "note": "superficie da drain di approvazioni/fondi residui; verdetto su fork"},
                )
    return None


def s_r16_allowance_sweeper(bundle: SourceBundle) -> SourceSignal | None:
    """Spender drenabile (allowance sniping, lato contratto): una funzione
    external/public NON protetta chiama `transferFrom(from, ...)` con `from` controllato
    dal chiamante (parametro arbitrario) -> chiunque puo' spostare i token di QUALUNQUE
    vittima che ha dato l'approvazione al contratto.

    Asimmetria onesta (come per il burn):
      - `transferFrom(msg.sender, ...)` tira i PROPRI token (il chiamante spende la propria
        allowance) -> sicuro, normale per un router.
      - `transferFrom(address(this), ...)` muove i fondi del contratto -> non e' una vittima.
      - `transferFrom(<param address>, ...)` da chiunque e senza guardia -> SWEEPER.
    Conservativo: salta se la funzione e' protetta (modificatore/ruolo/allowance) o se valida
    il `from` via FIRMA (permit/ecrecover) -> evita i FP su Permit2/EIP-2612.
    """
    sol = strip_comments(bundle.source_text)
    for f in functions(sol):
        if not _is_externally_callable(f.header):
            continue
        if _is_guarded(f.header, f.body) or _SIG_GUARD.search(f.body):
            continue
        params = _params_of(f.header)
        if not params:
            continue
        for m in _TRANSFER_FROM.finditer(f.body):
            from_expr = m.group(1)
            if _CALLER_REF.search(from_expr):
                continue  # tira i propri token -> sicuro
            idents = set(re.findall(r"[A-Za-z_]\w*", from_expr))
            if "this" in idents:
                continue  # address(this): fondi del contratto, non di una vittima
            if idents & params:          # `from` e' un parametro arbitrario della funzione
                return SourceSignal(
                    rule_id="R16_ALLOWANCE_SWEEP", severity="high", confidence=0.6,
                    title="transferFrom su `from` arbitrario senza access control "
                          "(spender drenabile: allowance di terzi a rischio)",
                    evidence={"function": f.name, "from": from_expr.strip(),
                              "note": "chiunque puo' spostare i token di chi ha approvato il "
                                      "contratto; verdetto su fork (lascia un'approvazione e drena)"},
                )
    return None


def analyze_source(bundle: SourceBundle) -> list[SourceSignal]:
    """Tutti i segnali source-grade per un bundle verificato."""
    if not bundle.source_text.strip():
        return []
    out: list[SourceSignal] = []
    r11 = s_r11_ctoken_donation(bundle)
    if r11:
        out.append(r11)
    out.extend(_supply_change_signals(bundle))
    r15 = s_r15_arbitrary_call(bundle)
    if r15:
        out.append(r15)
    r16 = s_r16_allowance_sweeper(bundle)
    if r16:
        out.append(r16)
    return out
