"""Deriva l'indirizzo di un CREATE top-level da (sender, nonce).

Perche' non fidarsi di `contractAddress` nel receipt: diversi provider pubblici
lo restituiscono nullo anche quando il deploy c'e' (verificato su Base: stesso
blocco, nodo diverso, risultati diversi). La formula e' deterministica:

    address = keccak256(rlp([sender, nonce]))[-20:]
"""

from __future__ import annotations

from eth_utils import keccak


def _rlp_bytes(data: bytes) -> bytes:
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) <= 55:
        return bytes([0x80 + len(data)]) + data
    raise ValueError("payload troppo lungo per questo caso d'uso")


def _rlp_int(value: int) -> bytes:
    if value == 0:
        return b"\x80"
    length = (value.bit_length() + 7) // 8
    return _rlp_bytes(value.to_bytes(length, "big"))


def _rlp_list(items: list[bytes]) -> bytes:
    payload = b"".join(items)
    if len(payload) <= 55:
        return bytes([0xC0 + len(payload)]) + payload
    length = (len(payload).bit_length() + 7) // 8
    return bytes([0xF7 + length]) + length.to_bytes(length, "big") + payload


def create_address(sender: str, nonce: int) -> str:
    sender_bytes = bytes.fromhex(sender[2:] if sender.startswith("0x") else sender)
    if len(sender_bytes) != 20:
        raise ValueError(f"sender non valido: {sender}")
    encoded = _rlp_list([_rlp_bytes(sender_bytes), _rlp_int(nonce)])
    return "0x" + keccak(encoded)[-20:].hex()
