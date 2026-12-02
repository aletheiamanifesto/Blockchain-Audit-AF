"""Espansione del grafo entita'/relazioni.

La stessa semantica del recursive CTE in docs/entity-graph.md, implementata in
memoria per i test e per il percorso "seed -> tutto cio' che e' collegato".
In produzione la query va in Postgres; qui la logica e' una sola.
"""

from __future__ import annotations

from dataclasses import dataclass, field

MAX_NODES = 200


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str
    block: int = 0
    evidence: dict = field(default_factory=dict)


@dataclass
class Subgraph:
    seed: str
    nodes: dict[str, dict] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    truncated: bool = False

    def add_node(self, address: str, **facts) -> None:
        # i fatti arrivano dallo store con la chiave "address" gia' dentro
        facts.pop("address", None)
        self.nodes.setdefault(address, {"address": address, **facts})


class Graph:
    """Grafo minimale con indici uscenti/entranti. Sostituibile dallo store Postgres."""

    def __init__(self) -> None:
        self.out: dict[str, list[Edge]] = {}
        self.inn: dict[str, list[Edge]] = {}
        self.nodes: dict[str, dict] = {}

    def upsert_entity(self, address: str, **facts) -> None:
        self.nodes.setdefault(address, {"address": address}).update(facts)

    def add_edge(self, edge: Edge) -> None:
        """Idempotente sulla chiave (src, dst, kind), come la PK della tabella."""
        for existing in self.out.get(edge.src, []):
            if existing.dst == edge.dst and existing.kind == edge.kind:
                return
        self.out.setdefault(edge.src, []).append(edge)
        self.inn.setdefault(edge.dst, []).append(edge)

    def expand(
        self,
        seed: str,
        depth: int = 2,
        kinds: set[str] | None = None,
        direction: str = "both",
        max_nodes: int = MAX_NODES,
    ) -> Subgraph:
        """BFS con guardia sui cicli: senza, i Safe e le impl condivise fanno esplodere il grafo."""
        sub = Subgraph(seed=seed)
        sub.add_node(seed, **self._facts(seed))
        frontier = [seed]
        visited = {seed}

        for _ in range(depth):
            nxt: list[str] = []
            for addr in frontier:
                for edge in self._edges_of(addr, direction):
                    if kinds and edge.kind not in kinds:
                        continue
                    sub.edges.append(edge)
                    if edge.dst not in visited:
                        visited.add(edge.dst)
                        sub.add_node(edge.dst, **self._facts(edge.dst))
                        nxt.append(edge.dst)
                    if len(sub.nodes) >= max_nodes:
                        sub.truncated = True
                        return sub
            frontier = nxt
            if not frontier:
                break
        return sub

    def _facts(self, address: str) -> dict:
        return {k: v for k, v in self.nodes.get(address, {}).items() if k != "address"}

    def _edges_of(self, address: str, direction: str) -> list[Edge]:
        if direction == "out":
            return list(self.out.get(address, []))
        if direction == "in":
            return list(self.inn.get(address, []))
        return list(self.out.get(address, [])) + list(self.inn.get(address, []))


def cluster_risk(findings: list[dict], tvl_usd: float = 0.0) -> dict:
    """Il rischio del cluster: molti contratti bucabili dello stesso deployer contano piu' di uno isolato."""
    if not findings:
        return {"entities": 0, "vulnerable": 0, "max_score": 0.0, "risk": 0.0}
    import math

    scores = [float(f.get("score", 0.0)) for f in findings]
    vulnerable = sum(1 for s in scores if s >= 55.0)
    breadth = min(10.0, math.log10(1 + max(tvl_usd, 0.0)) * 2)
    risk = max(scores) + 5 * min(max(vulnerable - 1, 0), 4) + breadth
    return {
        "entities": len(findings),
        "vulnerable": vulnerable,
        "max_score": round(max(scores), 2),
        "tvl_usd": tvl_usd,
        "risk": round(min(100.0, risk), 2),
    }
