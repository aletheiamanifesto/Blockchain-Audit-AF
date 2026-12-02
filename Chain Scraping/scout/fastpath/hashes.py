"""Hashing e deduplica per famiglia di bytecode.

code_hash        = keccak256(runtime)          -> identita' esatta
skeleton_hash    = keccak256(runtime senza coda metadata) -> famiglia
                   (stesso source, stesso compiler, immutables diversi)

Senza skeleton_hash, 500 copie dello stesso token sembrano 500 contratti nuovi.
"""

from __future__ import annotations

from dataclasses import dataclass

from eth_utils import keccak

_META_KEYS = (b"ipfs", b"bzzr0", b"bzzr1", b"solc", b"experimental")


@dataclass(frozen=True)
class CodeInfo:
    code_hash: str
    skeleton_hash: str
    size: int
    compiler: str | None
    metadata_tail: bytes


def _to_bytes(code: str | bytes) -> bytes:
    if isinstance(code, bytes):
        return code
    return bytes.fromhex(code[2:] if code.startswith("0x") else code)


def split_metadata(code: bytes) -> tuple[bytes, bytes]:
    """Ritorna (corpo, coda CBOR+len). Coda vuota se non riconosciuta."""
    if len(code) < 8:
        return code, b""
    length = int.from_bytes(code[-2:], "big")
    if length == 0 or length > 200 or length + 2 >= len(code):
        return code, b""
    tail = code[-(length + 2) :]
    if not any(k in tail for k in _META_KEYS):
        return code, b""
    return code[: -(length + 2)], tail


def parse_compiler(tail: bytes) -> str | None:
    """La versione solc e' 3 byte subito dopo la chiave 'solc' (>= 0.5.9)."""
    idx = tail.find(b"solc")
    if idx < 0 or idx + 8 > len(tail):
        return None
    # dopo "solc" c'e' l'header CBOR della byte string (0x43 = 3 byte)
    if tail[idx + 4] not in (0x42, 0x43):
        return None
    major, minor, patch = tail[idx + 5 : idx + 8]
    if major != 0 or minor > 9 or patch > 99:
        return None
    return f"{major}.{minor}.{patch}"


def analyze_code(code: str | bytes) -> CodeInfo:
    raw = _to_bytes(code)
    body, tail = split_metadata(raw)
    return CodeInfo(
        code_hash="0x" + keccak(raw).hex(),
        skeleton_hash="0x" + keccak(body).hex(),
        size=len(raw),
        compiler=parse_compiler(tail),
        metadata_tail=tail,
    )
