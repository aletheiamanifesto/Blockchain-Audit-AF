"""Il caso d'uso reale: cerco un hot wallet, voglio tutto cio' che ci gira intorno."""

from scout.graph.expand import Edge, Graph, cluster_risk

HOT = "0x" + "aa" * 20
C1 = "0x" + "c1" * 20
C2 = "0x" + "c2" * 20
IMPL = "0x" + "1m" * 20
POOL = "0x" + "90" * 20
TOKEN = "0x" + "70" * 20


def build() -> Graph:
    g = Graph()
    g.upsert_entity(HOT, kind="eoa", label="deployer seriale")
    g.upsert_entity(C1, kind="proxy")
    g.upsert_entity(C2, kind="contract")
    g.upsert_entity(IMPL, kind="implementation")
    g.upsert_entity(POOL, kind="pool")
    g.upsert_entity(TOKEN, kind="token")
    g.add_edge(Edge(HOT, C1, "DEPLOYED", block=100))
    g.add_edge(Edge(HOT, C2, "DEPLOYED", block=101))
    g.add_edge(Edge(C1, IMPL, "PROXY_TO", block=100))
    g.add_edge(Edge(C2, IMPL, "PROXY_TO", block=101))
    g.add_edge(Edge(POOL, TOKEN, "PAIR_OF"))
    g.add_edge(Edge(C1, POOL, "HOLDS"))
    g.add_edge(Edge(IMPL, C1, "CALLED"))  # arco all'indietro: il ciclo deve fermarsi
    return g


def test_da_un_eoa_si_arriva_a_tutto_il_cluster():
    sub = build().expand(HOT, depth=2)
    found = set(sub.nodes)
    assert {C1, C2, IMPL, POOL} <= found, found
    assert TOKEN not in found  # a 3 hop: il depth 2 non lo prende


def test_profondita_maggiore_raggiunge_i_token():
    sub = build().expand(HOT, depth=3)
    assert TOKEN in sub.nodes


def test_il_ciclo_non_esplode():
    g = build()
    sub = g.expand(IMPL, depth=5)  # IMPL -> C1 -> IMPL -> ...
    assert len(sub.nodes) <= 5
    assert not sub.truncated


def test_filtro_per_tipo_di_arco():
    # il filtro e' sulla traversata, non sull'output: da un proxy seguo solo PROXY_TO
    sub = build().expand(C1, depth=3, kinds={"PROXY_TO"})
    assert IMPL in sub.nodes
    assert POOL not in sub.nodes and HOT not in sub.nodes


def test_da_un_eoa_serve_deployed_nel_filtro():
    # trappola: filtrare solo PROXY_TO partendo da un EOA non trova nulla, perche'
    # il primo arco e' DEPLOYED. Il tool deve sempre includere il tipo del seme.
    vuoto = build().expand(HOT, depth=3, kinds={"PROXY_TO"})
    assert len(vuoto.nodes) == 1
    pieno = build().expand(HOT, depth=3, kinds={"DEPLOYED", "PROXY_TO"})
    assert {C1, C2, IMPL} <= set(pieno.nodes)


def test_arco_duplicato_non_entra_due_volte():
    g = build()
    g.add_edge(Edge(HOT, C1, "DEPLOYED", block=999))
    kinds = [e.kind for e in g.out[HOT]]
    assert kinds.count("DEPLOYED") == 2  # C1 e C2, non tre
    assert len(g.out[HOT]) == 2


def test_il_tetto_di_nodi_e_dichiarato():
    g = Graph()
    hub = "0x" + "00" * 20
    for i in range(300):
        g.add_edge(Edge(hub, f"0x{i:040x}", "DEPLOYED"))
    sub = g.expand(hub, depth=1, max_nodes=50)
    assert sub.truncated is True
    assert len(sub.nodes) <= 50


def test_rischio_di_cluster_cresce_con_i_contratti_bucabili():
    one = cluster_risk([{"score": 80.0}], tvl_usd=1000)
    many = cluster_risk([{"score": 80.0}, {"score": 70.0}, {"score": 60.0}], tvl_usd=1000)
    assert many["risk"] > one["risk"]
    assert many["risk"] <= 100.0
    assert one["vulnerable"] == 1


def test_cluster_vuoto():
    assert cluster_risk([])["risk"] == 0.0
