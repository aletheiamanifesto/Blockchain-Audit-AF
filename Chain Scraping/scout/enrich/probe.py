"""Sonda on-chain read-only: distingue veri positivi da falsi positivi sulle guardie.

Idea: un finding dice "funzione X senza guardia su msg.sender". Lo verifichiamo con un
singolo `eth_call` (NESSUNA transazione, NESSUN gas, NESSUNA chiave, NESSUN cambio di
stato) inviato da un EOA qualunque e senza ruoli (`from = 0x1111...1111`):

  - la chiamata RIVERTE con un errore di autorizzazione (Ownable/AccessControl/...)
      -> la guardia ESISTE e blocca un estraneo: il finding e' REFUTED (falso positivo).
      L'errore stesso e' l'evidenza.
  - la chiamata NON riverte
      -> nessuna guardia ha rifiutato il chiamante: CONFIRMED (il risultato grezzo e' l'evidenza).
  - la chiamata riverte per un motivo NON di autorizzazione (es. ERC1967InvalidImplementation,
    Panic, un errore ignoto)
      -> la guardia non c'e' (o e' superata) ma la chiamata fallisce per altro: UNCONFIRMED,
      con il motivo. La conferma piena (exploit) resta un PoC su fork, non questo stadio.

Confine whitehat: SOLO lettura. Mai firmare, mai spendere gas, mai cambiare stato. La
calldata e' azzerata (valori innocui), serve solo a far valutare la guardia dal nodo.
"""

from __future__ import annotations

import re
from typing import Any

from scout.chains.evm import EvmChain
from scout.chains.rpc import RpcError

# EOA di prova: nessun ruolo, nessun saldo, nessun significato. Se la funzione accetta
# una chiamata da QUI, non sta controllando chi chiama.
PROBE_FROM = "0x1111111111111111111111111111111111111111"

# regole a effetto reale su cui ha senso sondare la guardia (NON R03: delegatecall e'
# un contesto, non una funzione dispatchata -> niente da chiamare).
PROBE_RULES = {"R01", "R06", "R14", "R16"}

# selettori di revert di AUTORIZZAZIONE: se arriva uno di questi, la guardia blocca.
_AUTH_ERRORS: dict[str, str] = {
    "118cdaa7": "OwnableUnauthorizedAccount(address)",
    "e2517d3f": "AccessControlUnauthorizedAccount(address,bytes32)",
    "6697b232": "AccessControlBadConfirmation()",
    "82b42900": "Unauthorized()",
    "30cd7471": "NotOwner()",
    "c183bcef": "CallerNotAuthorized()",
    "ee90c468": "Forbidden()",
    "e07c8dba": "UUPSUnauthorizedCallContext()",
}

# revert NON di autorizzazione noti: la chiamata e' passata oltre la guardia (o non c'era)
# ma e' fallita per un altro motivo -> unconfirmed, non refuted.
_NON_AUTH_ERRORS: dict[str, str] = {
    "4e487b71": "Panic(uint256)",
    "4c9c8ce3": "ERC1967InvalidImplementation(address)",
    "b398979f": "ERC1967NonPayable()",
    "f92ee8a9": "InvalidInitialization()",
    "d7e6bcf8": "NotInitializing()",
    "d93c0665": "EnforcedPause()",
    "8dfc202b": "ExpectedPause()",
    "9996b315": "AddressEmptyCode(address)",
    "1425ea42": "FailedInnerCall()",
    "1e4fbdf7": "OwnableInvalidOwner(address)",
}

_ERROR_STRING = "08c379a0"  # Error(string): auth o no a seconda del messaggio

# parole che, in un Error(string), indicano un rifiuto di autorizzazione.
_AUTH_WORDS = (
    "owner", "admin", "auth", "role", "forbidden", "denied", "not allowed",
    "unauthorized", "permission", "only", "caller is not", "access", "restricted",
)

# gli URL RPC contengono la chiave API: non devono MAI finire in un campo persistito.
_URL_RE = re.compile(r"https?://\S+")


def _safe_err(exc: Exception) -> str:
    return _URL_RE.sub("<rpc>", str(exc))[:120]


def _strip0x(h: str) -> str:
    return h[2:] if h.startswith("0x") else h


def is_probe_candidate(signal: Any) -> bool:
    """Candidato = regola a effetto reale (R01/R06/R14/R16, mai R03) con guardia none/weak
    e un'entry ABI confermata (serve il selettore per costruire la calldata)."""
    short = signal.rule_id.split("_", 1)[0]
    if short not in PROBE_RULES:
        return False
    cap = signal.capability
    if cap is None or cap.entry is None or not cap.entry.selector:
        return False
    return cap.guard.status in ("none", "weak")


def zero_calldata(selector: str, args: list[str]) -> str:
    """selector + uno slot a zero per argomento. Valori innocui: la calldata serve solo a
    far valutare la guardia, non a costruire un exploit. Corretta per i tipi statici a 32
    byte (address/uintN/bytes32/bool); per i dinamici il nodo riverte e noi classifichiamo."""
    sel = _strip0x(selector)
    return "0x" + sel + ("00" * 32) * len(args or [])


def _decode_error_string(payload_hex: str) -> str:
    """Decodifica l'ABI di Error(string) (dopo il selettore). Ritorna '' se non decodificabile."""
    try:
        raw = bytes.fromhex(payload_hex)
        if len(raw) < 64:
            return ""
        offset = int.from_bytes(raw[0:32], "big")
        length = int.from_bytes(raw[offset:offset + 32], "big")
        start = offset + 32
        return raw[start:start + length].decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def decode_revert(data: str | None) -> tuple[str, bool | None, str]:
    """(label, is_auth, detail). is_auth: True=auth, False=non-auth, None=nessun dato."""
    if not data or _strip0x(data) == "":
        return ("nessun dato di revert", None, "il nodo non ha restituito byte di revert")
    body = _strip0x(data)
    sel = body[:8].lower()
    rest = body[8:]
    if sel in _AUTH_ERRORS:
        return (_AUTH_ERRORS[sel], True, f"errore di autorizzazione {_AUTH_ERRORS[sel]} (0x{sel})")
    if sel in _NON_AUTH_ERRORS:
        return (_NON_AUTH_ERRORS[sel], False, f"errore non di autorizzazione {_NON_AUTH_ERRORS[sel]} (0x{sel})")
    if sel == _ERROR_STRING:
        msg = _decode_error_string(rest)
        low = msg.lower()
        if any(w in low for w in _AUTH_WORDS):
            return ("Error(string)", True, f'revert con messaggio di auth: "{msg}"')
        return ("Error(string)", False, f'revert con messaggio: "{msg}"' if msg else "revert Error(string) vuoto")
    return (f"custom 0x{sel}", False, f"errore custom sconosciuto 0x{sel}: non classificabile come auth")


async def probe_call(
    chain: EvmChain, address: str, calldata: str, *, block: int | None = None,
    probe_from: str = PROBE_FROM,
) -> dict:
    """Esegue l'eth_call read-only e classifica l'esito. Non solleva mai.

    Ritorna confirm = {status, evidence, probe:{from, calldata, block, result|revert|error}}.
    status in {confirmed, refuted, unconfirmed}.
    """
    tag = "latest" if block is None else hex(block)
    tx = {"from": probe_from, "to": address, "data": calldata}  # NIENTE value, NIENTE gas
    probe_rec: dict[str, Any] = {"from": probe_from, "calldata": calldata, "block": tag}

    try:
        result = await chain.rpc.call("eth_call", [tx, tag])
    except RpcError as exc:
        # revert logico (200 con error): se c'e' data, sono i byte del revert
        if exc.data:
            label, is_auth, detail = decode_revert(exc.data if isinstance(exc.data, str) else None)
            probe_rec["revert"] = exc.data if isinstance(exc.data, str) else str(exc.data)[:200]
            if is_auth is True:
                return {"status": "refuted",
                        "evidence": f"la guardia blocca un chiamante senza ruoli: {detail}",
                        "probe": probe_rec}
            return {"status": "unconfirmed",
                    "evidence": f"nessun blocco di auth, ma la chiamata fallisce: {detail}; "
                                f"conferma piena solo con payload valido su fork",
                    "probe": probe_rec}
        # errore RPC logico senza dati di revert (es. 'execution reverted' nudo)
        msg = (exc.message or "").lower()
        probe_rec["error"] = _safe_err(exc)
        if "revert" in msg and any(w in msg for w in _AUTH_WORDS):
            return {"status": "refuted",
                    "evidence": f"revert di autorizzazione (messaggio del nodo): {_safe_err(exc)}",
                    "probe": probe_rec}
        return {"status": "unconfirmed",
                "evidence": f"revert senza dati classificabili dal nodo: {_safe_err(exc)}",
                "probe": probe_rec}
    except Exception as exc:  # noqa: BLE001 - RPC giu'/timeout: mai eccezione non gestita
        probe_rec["error"] = _safe_err(exc)
        return {"status": "unconfirmed",
                "evidence": f"sonda non eseguita: RPC non raggiungibile ({_safe_err(exc)})",
                "probe": probe_rec}

    # nessun revert: nessuna guardia ha rifiutato il chiamante senza ruoli
    res_hex = result if isinstance(result, str) else "0x"
    probe_rec["result"] = res_hex[:132]  # primi ~2 slot, evidenza compatta
    return {"status": "confirmed",
            "evidence": f"eth_call da un EOA senza ruoli ({probe_from}) non e' stato rifiutato: "
                        f"nessuna guardia su msg.sender (result={res_hex[:66]})",
            "probe": probe_rec}


async def probe_signal(
    chain: EvmChain, address: str, signal: Any, *, block: int | None = None,
    probe_from: str = PROBE_FROM,
) -> Any:
    """Sonda un singolo segnale candidato e scrive il confirm nella sua capability.

    Ritorna il segnale aggiornato (capability.confirm = {status, detail, probe}). Se non e'
    un candidato, lo ritorna invariato.
    """
    if not is_probe_candidate(signal):
        return signal
    cap = signal.capability
    calldata = zero_calldata(cap.entry.selector, cap.entry.args)
    confirm = await probe_call(chain, address, calldata, block=block, probe_from=probe_from)

    new_confirm = cap.confirm.model_copy(update={
        "status": confirm["status"],
        "detail": confirm["evidence"],
        "probe": confirm["probe"],
    })
    new_cap = cap.model_copy(update={"confirm": new_confirm})
    return signal.model_copy(update={"capability": new_cap})
