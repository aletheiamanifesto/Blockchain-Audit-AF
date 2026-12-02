"""Che cos'e' il "codice" restituito da eth_getCode: contratto vero o puntatore?

Dalla hard fork Pectra (EIP-7702) un conto normale (EOA) puo' delegare il
proprio codice: `eth_getCode` allora restituisce un DESIGNATORE di 23 byte

    0xef 01 00 || <20 byte: indirizzo dell'implementazione>

che NON e' un programma eseguibile: e' un puntatore a dove stanno le regole.
Disassemblarlo e' un errore -- i byte dell'indirizzo vengono letti come opcode
e nascono segnali fantasma (un byte 0x32 sembra ORIGIN, 0xff sembra SELFDESTRUCT).

Nota di sicurezza: dall'EIP-3541 nessun codice runtime *legittimo* puo' iniziare
con 0xef, quindi un prefisso 0xef e' sempre "non e' codice normale".
"""

from __future__ import annotations

# designatore di delega EIP-7702: 0xef0100 + 20 byte di indirizzo = 23 byte
_DELEGATION_PREFIX = "ef0100"
_DELEGATION_LEN = 23  # byte


def _strip(code: str) -> str:
    return code[2:] if code.startswith(("0x", "0X")) else code


def delegation_target(code: str) -> str | None:
    """Se `code` e' una delega EIP-7702, ritorna l'indirizzo puntato; altrimenti None.

    >>> delegation_target("0xef0100" + "11"*20)
    '0x1111111111111111111111111111111111111111'
    >>> delegation_target("0x6080604052")  # contratto normale
    """
    body = _strip(code).lower()
    if len(body) != _DELEGATION_LEN * 2:
        return None
    if not body.startswith(_DELEGATION_PREFIX):
        return None
    return "0x" + body[len(_DELEGATION_PREFIX):]


def is_delegation(code: str) -> bool:
    return delegation_target(code) is not None
