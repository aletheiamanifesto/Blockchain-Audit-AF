"""Disassembler minimale + estrazione dei selector con range di funzione.

Il punto chiave: non "il contratto contiene tx.origin", ma "la funzione
setOwner() contiene un confronto con ORIGIN". Senza lo scope per funzione,
`delegatecall` e `tx.origin` flaggano il 40% dei contratti e il bot smette
di leggerci.
"""

from __future__ import annotations

from dataclasses import dataclass, field

PUSH1, PUSH4 = 0x60, 0x63
PUSH32 = 0x7F
EQ, LT, GT = 0x14, 0x10, 0x11
JUMPI, JUMPDEST = 0x57, 0x5B


@dataclass(frozen=True)
class Op:
    offset: int
    op: int
    data: bytes


def iter_ops(code: bytes):
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        if PUSH1 <= op <= PUSH32:
            size = op - PUSH1 + 1
            yield Op(i, op, code[i + 1 : i + 1 + size])
            i += 1 + size
        else:
            yield Op(i, op, b"")
            i += 1


@dataclass
class Disassembly:
    code: bytes
    ops: list[Op] = field(default_factory=list)
    jumpdests: set[int] = field(default_factory=set)
    # selector -> (start, end) del corpo della funzione
    functions: dict[int, tuple[int, int]] = field(default_factory=dict)

    @classmethod
    def build(cls, code: bytes) -> "Disassembly":
        d = cls(code=code)
        d.ops = list(iter_ops(code))
        d.jumpdests = {o.offset for o in d.ops if o.op == JUMPDEST}
        d.functions = _dispatcher(d)
        return d

    def has_op(self, op: int, start: int = 0, end: int | None = None) -> bool:
        end = len(self.code) if end is None else end
        return any(o.op == op and start <= o.offset < end for o in self.ops)

    def count_op(self, op: int, start: int = 0, end: int | None = None) -> int:
        end = len(self.code) if end is None else end
        return sum(1 for o in self.ops if o.op == op and start <= o.offset < end)

    def body(self, selector: int) -> tuple[int, int] | None:
        return self.functions.get(selector)


def _dispatcher(d: "Disassembly") -> dict[int, tuple[int, int]]:
    """Solidity usa EQ (<=0.8.19) oppure GT/LT (binary search, >=0.8.20)."""
    entries: dict[int, int] = {}
    ops = d.ops
    for idx, op in enumerate(ops):
        if op.op != PUSH4 or len(op.data) != 4:
            continue
        if idx + 1 >= len(ops) or ops[idx + 1].op not in (EQ, GT, LT):
            continue
        selector = int.from_bytes(op.data, "big")
        for nxt in ops[idx + 2 : idx + 5]:
            if PUSH1 <= nxt.op <= PUSH32 and nxt.data:
                target = int.from_bytes(nxt.data, "big")
                if target in d.jumpdests:
                    entries.setdefault(selector, target)
                break
    starts = sorted(set(entries.values()))
    out: dict[int, tuple[int, int]] = {}
    for selector, start in entries.items():
        nxt = next((s for s in starts if s > start), len(d.code))
        out[selector] = (start, nxt)
    return out
