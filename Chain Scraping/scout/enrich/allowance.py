"""Indicizzatore di esposizione da allowance (lato vittima, audit — NON esecuzione).

Domanda a cui risponde: *dato uno spender che un detector ha gia' segnalato come
drenabile (R15 call arbitraria / R16 sweeper), CHI e' esposto?* Cioe' quali owner
hanno un'approvazione VIVA verso quello spender, cosi' da quantificare la superficie
reale di un allowance-sniping e metterla nel report.

Il tool **rileva e quantifica**, non drena nulla. Questo modulo e' read-only: legge
log e fa `eth_call allowance(...)`. Non costruisce transazioni, non firma, non spende.

Trappole gestite esplicitamente (ordinate per frequenza reale):

  1. Allowance parziale / log non affidabile -> il log serve SOLO a scoprire le coppie
     (owner, token); il valore vivo viene SEMPRE da una lettura fresca di `allowance()`.
  2. Revoca `approve(0)` -> emette un altro Approval con value 0: la lettura fresca lo
     vede a 0 e l'esposizione cade da sola (nessuna ricostruzione dal log).
  3. Allowance gia' consumata da altri -> idem, lettura fresca.
  4. Blacklist/pausa (USDT/USDC): il `transferFrom` puo' revertire pur con allowance viva
     -> NON lo assumiamo drenabile in silenzio: e' un caveat del report.
  5. Fee-on-transfer / rebasing -> l'importo realizzabile differisce da quello letto:
     caveat del report.
  6. Approval falsi da token honeypot -> verifichiamo con `allowance()`; se la call
     reverte o non conferma, l'esposizione NON e' contata (va in `unverifiable`).
  7. Proxy/upgradeable: stesso indirizzo, codice diverso -> caveat (lo spender puo'
     cambiare codice dopo lo snapshot).
  8. Permit2 (0x000000000022D473030F116dDEE9F6B43aC78BA3): evento e semantica diversi,
     con SCADENZA; leggiamo `allowance(owner, token, spender)` dal Permit2 e scartiamo
     le scadute (meta' di quelle trovate lo sono).
  9. EIP-2612 permit: firma off-chain; l'impl standard emette Approval, molte no ->
     non scopribile dai log: lo diciamo nel `coverage_note` (assenza != sicurezza).
 10. getLogs che droppa/va in timeout (BSC public node inaffidabili) -> range suddiviso
     ricorsivamente; i buchi non recuperati sono segnati (`gaps`, `scanned_ok=False`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scout.chains.evm import EvmChain
from scout.chains.rpc import JsonRpc, RpcError

# --- costanti verificate (keccak) ----------------------------------------- #
# ERC20 Approval(address owner, address spender, uint256 value)
TOPIC_ERC20_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
# ERC721/1155 ApprovalForAll(address owner, address operator, bool approved)
TOPIC_APPROVAL_FOR_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
# Permit2 Approval(address owner, address token, address spender, uint160 amount, uint48 expiration)
TOPIC_PERMIT2_APPROVAL = "0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b"

PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"

_SEL_ALLOWANCE = "0xdd62ed3e"          # allowance(address,address)
_SEL_IS_APPROVED_FOR_ALL = "0xe985e9c5"  # isApprovedForAll(address,address)
_SEL_PERMIT2_ALLOWANCE = "0x927da105"  # allowance(address,address,address) -> (uint160,uint48,uint48)

_UINT256_MAX = (1 << 256) - 1
_UINT48_MAX = (1 << 48) - 1
# soglia "unlimited": molti token approvano uint256 max o uint96/uint160 max
_UNLIMITED_THRESHOLD = (1 << 255)


# --- modello --------------------------------------------------------------- #

@dataclass(frozen=True)
class ApprovalEvent:
    """Una riga di log decodificata. `log_value` NON e' affidabile (va riletto)."""
    kind: str            # "erc20" | "operator" | "permit2"
    owner: str
    token: str           # contratto del token (per permit2: il token, non il Permit2)
    spender: str
    log_value: int = 0   # valore/flag dal log — solo indicativo
    expiration: int = 0  # solo permit2
    block: int = 0


@dataclass(frozen=True)
class Exposure:
    """Esposizione CONFERMATA da lettura fresca: l'owner puo' perdere questi fondi
    verso lo spender finche' l'approvazione resta viva."""
    kind: str
    owner: str
    token: str
    spender: str
    amount: int          # allowance viva (raw); per operator = -1 (tutti i token)
    unlimited: bool
    expiration: int = 0  # permit2: timestamp di scadenza (0 = n/d)


@dataclass
class ExposureReport:
    spender: str
    chain_id: int
    from_block: int
    to_block: int
    exposures: list[Exposure] = field(default_factory=list)
    unverifiable: int = 0          # coppie scoperte ma non confermabili (revert/honeypot)
    expired_permit2: int = 0       # permit2 scoperti ma gia' scaduti
    gaps: list[tuple[int, int]] = field(default_factory=list)  # range non scanditi
    caveats: list[str] = field(default_factory=list)
    coverage_note: str = ""
    risk: str = "none"             # none|low|medium|high|critical (settato dal join)
    risk_reasons: list[str] = field(default_factory=list)

    @property
    def scanned_ok(self) -> bool:
        return not self.gaps

    @property
    def victims(self) -> int:
        return len({(e.owner, e.token) for e in self.exposures})

    @property
    def unlimited_count(self) -> int:
        return sum(1 for e in self.exposures if e.unlimited)

    def as_dict(self) -> dict[str, Any]:
        return {
            "spender": self.spender, "chain_id": self.chain_id,
            "from_block": self.from_block, "to_block": self.to_block,
            "victims": self.victims, "exposures": len(self.exposures),
            "unlimited": self.unlimited_count, "unverifiable": self.unverifiable,
            "expired_permit2": self.expired_permit2, "scanned_ok": self.scanned_ok,
            "gaps": self.gaps, "risk": self.risk, "risk_reasons": self.risk_reasons,
            "caveats": self.caveats, "coverage_note": self.coverage_note,
            "items": [
                {"kind": e.kind, "owner": e.owner, "token": e.token,
                 "amount": ("all" if e.amount < 0 else str(e.amount)),
                 "unlimited": e.unlimited, "expiration": e.expiration}
                for e in self.exposures
            ],
        }


# --- decode (puro) --------------------------------------------------------- #

def _addr(topic: str) -> str:
    """Ultimi 20 byte di un topic -> indirizzo checksummato in minuscolo (0x + 40)."""
    t = topic.lower().removeprefix("0x").rjust(64, "0")
    return "0x" + t[-40:]


def _int(hexstr: str | None) -> int:
    if not hexstr or hexstr in ("0x", ""):
        return 0
    try:
        return int(hexstr, 16)
    except ValueError:
        return 0


def _data_words(data: str | None) -> list[int]:
    """Divide il campo data in parole da 32 byte."""
    d = (data or "").lower().removeprefix("0x")
    return [int(d[i:i + 64], 16) for i in range(0, len(d) - len(d) % 64, 64)] if d else []


def decode_approval_log(log: dict[str, Any]) -> ApprovalEvent | None:
    """Decodifica un log Approval/ApprovalForAll/Permit2 in base alla FORMA.

    Ritorna None per i log fuori ambito (ERC721 a singolo tokenId: 4 topic con
    tokenId indicizzato; qui interessa solo l'esposizione su interi saldi/collezioni).
    """
    topics = [t.lower() for t in (log.get("topics") or [])]
    if not topics:
        return None
    t0 = topics[0]
    block = _int(log.get("blockNumber"))
    addr = (log.get("address") or "").lower()

    if t0 == TOPIC_ERC20_APPROVAL:
        # ERC20: 3 topic + data (value). ERC721 singolo: 4 topic (tokenId indicizzato) -> skip.
        if len(topics) != 3:
            return None
        words = _data_words(log.get("data"))
        value = words[0] if words else 0
        return ApprovalEvent("erc20", _addr(topics[1]), addr, _addr(topics[2]),
                             log_value=value, block=block)

    if t0 == TOPIC_APPROVAL_FOR_ALL:
        if len(topics) != 3:
            return None
        words = _data_words(log.get("data"))
        approved = bool(words[0]) if words else False
        return ApprovalEvent("operator", _addr(topics[1]), addr, _addr(topics[2]),
                             log_value=int(approved), block=block)

    if t0 == TOPIC_PERMIT2_APPROVAL:
        if len(topics) != 4:
            return None
        words = _data_words(log.get("data"))
        amount = words[0] if len(words) > 0 else 0
        expiration = words[1] if len(words) > 1 else 0
        # per permit2 il "token" sta nel topic[2], lo spender nel topic[3]
        return ApprovalEvent("permit2", _addr(topics[1]), _addr(topics[2]), _addr(topics[3]),
                             log_value=amount, expiration=expiration, block=block)

    return None


def candidates_for_spender(events: list[ApprovalEvent], spender: str) -> list[ApprovalEvent]:
    """Deduplica le coppie (kind, owner, token) che riguardano lo spender.

    Tiene l'evento piu' recente per coppia (solo per ordinare; il valore vivo verra'
    comunque riletto). Filtra per spender per robustezza anche su log non pre-filtrati.
    """
    sp = spender.lower()
    latest: dict[tuple[str, str, str], ApprovalEvent] = {}
    for e in events:
        if e.spender.lower() != sp:
            continue
        key = (e.kind, e.owner.lower(), e.token.lower())
        prev = latest.get(key)
        if prev is None or e.block >= prev.block:
            latest[key] = e
    return list(latest.values())


# --- letture fresche (richieste eth_call da costruire) --------------------- #

def _pad_arg(addr: str) -> str:
    return addr.lower().removeprefix("0x").rjust(64, "0")


def verify_calls(cands: list[ApprovalEvent], spender: str) -> list[tuple[str, list[Any]]]:
    """Costruisce le eth_call di verifica fresca, una per candidato, nell'ordine dato.

    - erc20:    token.allowance(owner, spender)
    - operator: token.isApprovedForAll(owner, spender)
    - permit2:  Permit2.allowance(owner, token, spender)
    """
    sp = spender.lower()
    calls: list[tuple[str, list[Any]]] = []
    for e in cands:
        if e.kind == "erc20":
            data = _SEL_ALLOWANCE + _pad_arg(e.owner) + _pad_arg(sp)
            to = e.token
        elif e.kind == "operator":
            data = _SEL_IS_APPROVED_FOR_ALL + _pad_arg(e.owner) + _pad_arg(sp)
            to = e.token
        elif e.kind == "permit2":
            data = _SEL_PERMIT2_ALLOWANCE + _pad_arg(e.owner) + _pad_arg(e.token) + _pad_arg(sp)
            to = PERMIT2
        else:
            # kind sconosciuto: segnaposto, verra' trattato come non verificabile
            calls.append(("eth_call", [{"to": "0x", "data": "0x"}, "latest"]))
            continue
        calls.append(("eth_call", [{"to": to, "data": data}, "latest"]))
    return calls


def reconcile(
    cands: list[ApprovalEvent],
    results: list[str | None],
    spender: str,
    now_ts: int = 0,
) -> tuple[list[Exposure], int, int]:
    """Riconcilia i candidati con le letture fresche. Ritorna (esposizioni_vive,
    non_verificabili, permit2_scaduti).

    Regole (tutte le trappole di valore si risolvono qui, sulla lettura fresca):
      - erc20:    amount>0 => esposto; unlimited se >= 2^255.
      - operator: True => esposto (tutti i token della collezione; amount=-1).
      - permit2:  amount>0 E non scaduto (expiration >= now_ts) => esposto.
      - call che reverte / risultato vuoto => NON contata (unverifiable).
    """
    sp = spender.lower()
    out: list[Exposure] = []
    unverifiable = 0
    expired = 0
    for e, res in zip(cands, results):
        if res is None or res in ("", "0x"):
            unverifiable += 1
            continue
        if e.kind == "operator":
            # bool: ultima parola != 0
            if _int(res) != 0:
                out.append(Exposure("operator", e.owner, e.token, sp,
                                    amount=-1, unlimited=True))
            # False => revocato/mai dato: non esposto (non e' unverifiable)
            continue
        words = _data_words(res)
        if not words:
            unverifiable += 1
            continue
        if e.kind == "erc20":
            amt = words[0]
            if amt > 0:
                out.append(Exposure("erc20", e.owner, e.token, sp,
                                    amount=amt, unlimited=amt >= _UNLIMITED_THRESHOLD))
            continue
        if e.kind == "permit2":
            amt = words[0] & ((1 << 160) - 1)
            exp = (words[1] & _UINT48_MAX) if len(words) > 1 else 0
            if amt <= 0:
                continue
            if now_ts and exp and exp < now_ts:
                expired += 1
                continue
            out.append(Exposure("permit2", e.owner, e.token, sp, amount=amt,
                                unlimited=amt >= ((1 << 160) - 1), expiration=exp))
            continue
        unverifiable += 1
    return out, unverifiable, expired


_STANDARD_CAVEATS = [
    "transferFrom puo' revertire su token con blacklist/pausa (USDT/USDC): esposizione "
    "presente != necessariamente drenabile per quell'owner.",
    "fee-on-transfer / rebasing: l'importo realizzabile puo' differire dall'allowance.",
    "lo spender potrebbe essere un proxy upgradeable: il codice puo' cambiare dopo lo snapshot.",
    "gli importi sono uno snapshot al blocco indicato; owner e spender possono cambiare stato subito dopo.",
]
_COVERAGE_NOTE = (
    "non scopribili da questo scan dei log: (a) grant EIP-2612 permit da impl che NON emette "
    "Approval, (b) approvazioni ERC721 a singolo tokenId. L'assenza qui non e' una prova di sicurezza."
)


def build_report(
    spender: str,
    chain_id: int,
    from_block: int,
    to_block: int,
    exposures: list[Exposure],
    unverifiable: int,
    expired_permit2: int,
    gaps: list[tuple[int, int]],
) -> ExposureReport:
    return ExposureReport(
        spender=spender.lower(), chain_id=chain_id,
        from_block=from_block, to_block=to_block,
        exposures=exposures, unverifiable=unverifiable,
        expired_permit2=expired_permit2, gaps=list(gaps),
        caveats=list(_STANDARD_CAVEATS), coverage_note=_COVERAGE_NOTE,
    )


def join_findings(report: ExposureReport, spender_rule_ids: list[str]) -> ExposureReport:
    """Incrocia l'esposizione con i finding sullo spender (R15/R16...) e assegna il
    rischio del report. Nessun'esposizione viva => niente da drenare, a prescindere
    dalla gravita' statica dello spender (onesto: la superficie e' vuota)."""
    flagged = {r for r in spender_rule_ids if r in ("R15_ARBITRARY_EXTERNAL_CALL", "R16_ALLOWANCE_SWEEP")}
    victims = report.victims
    unlimited = report.unlimited_count
    reasons: list[str] = []
    if flagged:
        reasons.append(f"spender segnalato {sorted(flagged)} (superficie drenabile)")
    if victims == 0:
        report.risk = "low" if flagged else "none"
        reasons.append("nessuna allowance viva verso lo spender allo snapshot "
                       "(superficie vuota; vedi coverage_note per i limiti dello scan)")
        report.risk_reasons = reasons
        return report
    reasons.append(f"{victims} owner con allowance viva ({unlimited} illimitata)")
    if flagged and (unlimited > 0 or victims >= 5):
        report.risk = "critical"
    elif flagged:
        report.risk = "high"
    elif unlimited > 0 or victims >= 20:
        report.risk = "medium"
    else:
        report.risk = "low"
    if not report.scanned_ok:
        reasons.append(f"scan PARZIALE: {len(report.gaps)} range non recuperati (conteggio e' un floor)")
    report.risk_reasons = reasons
    return report


# --- scanner live (orchestrazione sopra JsonRpc) --------------------------- #

async def _get_logs_chunked(
    rpc: JsonRpc,
    *,
    address: str | None,
    topics: list[Any],
    from_block: int,
    to_block: int,
    gaps: list[tuple[int, int]],
    max_span: int = 2000,
) -> list[dict[str, Any]]:
    """eth_getLogs con suddivisione ricorsiva del range su errore o risultato troppo
    grande. I range che restano irrecuperabili (span==0) vanno in `gaps`."""
    out: list[dict[str, Any]] = []
    stack: list[tuple[int, int]] = [(from_block, to_block)]
    while stack:
        lo, hi = stack.pop()
        if lo > hi:
            continue
        flt: dict[str, Any] = {
            "fromBlock": hex(lo), "toBlock": hex(hi), "topics": topics,
        }
        if address:
            flt["address"] = address
        try:
            res = await rpc.call("eth_getLogs", [flt])
            if res is None:
                raise RpcError(-1, "null result", "eth_getLogs")
            # alcuni nodi segnalano l'eccesso come risultato troncato: se il range e'
            # grande e torniamo vicino a un limite tipico (10k), suddividiamo comunque.
            if len(res) >= 10000 and hi > lo:
                mid = (lo + hi) // 2
                stack.append((mid + 1, hi))
                stack.append((lo, mid))
                continue
            out.extend(res)
        except Exception:  # noqa: BLE001 — getLogs inaffidabile (BSC public node): suddividi
            if hi > lo:
                mid = (lo + hi) // 2
                stack.append((mid + 1, hi))
                stack.append((lo, mid))
            else:
                gaps.append((lo, hi))  # singolo blocco irrecuperabile
    return out


async def scan_spender_exposure(
    chain: EvmChain,
    spender: str,
    from_block: int,
    to_block: int | None = None,
    *,
    include_permit2: bool = True,
    spender_rule_ids: list[str] | None = None,
) -> ExposureReport:
    """Scansione end-to-end read-only: scopre le approvazioni verso `spender`, rilegge
    fresche le allowance, applica le trappole e produce il report (con rischio)."""
    rpc = chain.rpc
    head = await chain.head()
    hi = head if to_block is None else to_block
    # timestamp del blocco di riferimento (per la scadenza Permit2)
    blk = await chain.block(hi)
    now_ts = _int(blk.get("timestamp")) if blk else 0

    sp_topic = "0x" + _pad_arg(spender)
    gaps: list[tuple[int, int]] = []

    # discovery: tre filtri distinti (spender in posizione topic diversa per tipo)
    erc20_logs = await _get_logs_chunked(
        rpc, address=None, topics=[TOPIC_ERC20_APPROVAL, None, sp_topic],
        from_block=from_block, to_block=hi, gaps=gaps)
    operator_logs = await _get_logs_chunked(
        rpc, address=None, topics=[TOPIC_APPROVAL_FOR_ALL, None, sp_topic],
        from_block=from_block, to_block=hi, gaps=gaps)
    permit2_logs: list[dict[str, Any]] = []
    if include_permit2:
        permit2_logs = await _get_logs_chunked(
            rpc, address=PERMIT2,
            topics=[TOPIC_PERMIT2_APPROVAL, None, None, sp_topic],
            from_block=from_block, to_block=hi, gaps=gaps)

    events: list[ApprovalEvent] = []
    for lg in (*erc20_logs, *operator_logs, *permit2_logs):
        ev = decode_approval_log(lg)
        if ev is not None:
            events.append(ev)

    cands = candidates_for_spender(events, spender)

    # verifica fresca in batch (una call per candidato)
    results = await rpc.batch(verify_calls(cands, spender)) if cands else []
    exposures, unverifiable, expired = reconcile(cands, results, spender, now_ts=now_ts)

    report = build_report(spender, chain.cfg.id, from_block, hi,
                          exposures, unverifiable, expired, gaps)
    return join_findings(report, spender_rule_ids or [])
