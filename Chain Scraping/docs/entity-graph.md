# Livello entita'/relazioni: da "un contratto" a "tutto cio' che ci gira intorno"

Requisito: dato un seme (un hot wallet, un contratto, un token), il sistema deve
restituire in modo semplice tutto cio' che e' collegato — contratti deployati,
implementazioni dietro proxy, pool, token, owner, signer — e i finding che li riguardano.

Perche' e' un'estensione naturale e non un secondo progetto: il fast path **gia' estrae**
tutti questi archi mentre analizza un blocco. Deployer, factory, implementazione dietro
proxy, famiglia di bytecode: sono campi che servono al finding. Il grafo e' la stessa
informazione letta al contrario. Costo RPC aggiuntivo: **zero**.

## 1. Modello

Nodi (`entities`): un indirizzo, con un tipo e i fatti noti.

```
entity(address PK, chain_id, kind, first_seen_block, last_seen_block, labels jsonb)
kind: eoa | contract | proxy | implementation | token | pool | factory | safe | unknown
```

Archi (`edges`): tipizzati, diretti, con evidenza e blocco. Mai un arco senza provenienza.

| kind | da -> a | origine (costo) |
|---|---|---|
| `DEPLOYED` | eoa -> contract | receipt del CREATE (0) |
| `DEPLOYED_BY_FACTORY` | factory -> contract | trace/log factory (0-1 call) |
| `PROXY_TO` | proxy -> implementation | storage EIP-1967 (gia' letto) |
| `ADMIN_OF` | eoa -> proxy | slot admin (gia' letto) |
| `OWNS` | eoa -> contract | `owner()` via eth_call (1 call, lazy) |
| `FUNDED` | eoa -> eoa | prima tx in ingresso (1 call, lazy) |
| `SIGNER_OF` | eoa -> safe | `getOwners()` (1 call, lazy) |
| `HOLDS` | address -> token | Transfer nei receipt (0) |
| `PAIR_OF` | pool -> token | `token0`/`token1` (2 call, gia' previste per TVL) |
| `SAME_FAMILY` | contract -> family | skeleton_hash (0) |
| `CALLED` | address -> contract | prima interazione osservata (0) |

`edges(src, dst, kind, chain_id, block, tx_hash, evidence jsonb, PRIMARY KEY (chain_id, src, dst, kind))`
— la primary key rende l'inserimento idempotente: lo stesso arco visto due volte e' un
`ON CONFLICT DO NOTHING`, non un duplicato.

## 2. Espansione (la parte "semplice")

Una sola chiamata, indipendente dal tipo di seme:

```
GET /graph/{address}?depth=2&kinds=DEPLOYED,PROXY_TO,OWNS,HOLDS&min_score=0
```

Ritorna:

```json
{
  "seed": "0xhotwallet",
  "nodes": [{"address": "0x..", "kind": "eoa", "label": "deployer seriale"}],
  "edges": [{"src": "0x..", "dst": "0x..", "kind": "DEPLOYED", "block": 21840123}],
  "findings": [{"finding_id": "0x..", "score": 82.4, "bucket": "alert", "address": "0x.."}],
  "cluster": {"entities": 41, "contracts": 12, "tvl_usd": 830000.0, "max_score": 82.4, "risk": 88.1}
}
```

Implementazione pragmatica: Postgres, recursive CTE con guardia sui cicli e limite di
profondita' (2-3 hop coprono quasi tutti i casi reali), indici su `(src, kind)` e
`(dst, kind)`. Neo4j non serve a queste dimensioni e aggiunge un servizio da gestire.

```sql
WITH RECURSIVE walk(addr, depth, path) AS (
  SELECT $1::bytea, 0, ARRAY[$1::bytea]
  UNION ALL
  SELECT e.dst, w.depth + 1, w.path || e.dst
  FROM walk w JOIN edges e ON e.src = w.addr AND e.chain_id = $2
  WHERE w.depth < $3 AND e.kind = ANY($4) AND NOT e.dst = ANY(w.path)
)
SELECT DISTINCT addr FROM walk;
```

Guardia sui cicli (`NOT e.dst = ANY(path)`) obbligatoria: i Safe si referenziano tra loro
e i proxy puntano a implementazioni condivise, quindi senza di essa il CTE esplode.

## 3. Rischio di cluster

Il finding e' per contratto; il cluster e' cio' che interessa a chi indaga su un wallet.

```
risk = min(100, max(score_finding) + 5 * min(contratti_vulnerabili - 1, 4) + breadth_bonus)
breadth_bonus = min(10, log10(1 + tvl_totale) * 2)
```

Un EOA con 40 contratti e 3 bucabili e' piu' interessante di un contratto isolato con lo
stesso score: e' un pattern (deployer seriale, stessa factory, stesso bug), e il rescue puo'
coprire tutti e tre con un solo exploit.

## 4. Aggancio all'agentic framework

Il grafo e' la superficie di tool dell'agente. Non endpoint specifici, ma primitive:

| tool | firma | uso dell'agente |
|---|---|---|
| `scout_lookup` | `(address) -> EntityCard` | "che cos'e' questo indirizzo" |
| `scout_neighbors` | `(address, kinds, depth) -> Subgraph` | "tutto cio' che e' collegato" |
| `scout_findings` | `(seed_or_cluster, min_score) -> Finding[]` | "cosa c'e' di bucabile qui" |
| `scout_expand` | `(subgraph, kinds) -> Subgraph` | espansione incrementale a hop |
| `scout_watch` | `(address, webhook) -> subscription` | nuovi finding nel cluster |
| `scout_feedback` | `(finding_id, outcome)` | calibrazione |

Loop dell'agente, in pratica:

```
seed (hot wallet o contratto)
  -> scout_lookup            (che tipo di entita' e')
  -> scout_neighbors depth 2  (contratti, proxy, impl, pool)
  -> scout_findings           (finding esistenti nel cluster, ordinati per score)
  -> se score alto: deep path (Slither/simulazione) sui nodi con TVL
  -> se confermato: rescue / alert, e feedback a scout
  -> scout_watch              (il cluster resta monitorato per sempre)
```

Due proprieta' che rendono il tutto usabile da un LLM e non solo da un umano:

1. **Risposte bounded.** Ogni tool ritorna un subgraph con un tetto di nodi (es. 200) e un
   campo `truncated: true` con il criterio di taglio: l'agente sa che deve espandere, non
   riceve 40k righe e va in context overflow.
2. **Ogni arco porta l'evidenza.** `{"kind": "OWNS", "evidence": {"method": "owner()",
   "block": 21840123}}`: l'agente puo' citare la fonte e l'umano puo' verificarla. Un
   grafo senza provenienza e' un'opinione.

## 5. Cosa cambia nel piano

Nessuno step nuovo: il grafo si popola dentro lo Step 1 (gli archi `DEPLOYED`, `PROXY_TO`,
`SAME_FAMILY` escono dallo stesso passaggio) e si espone nello Step 5 (API). Gli archi
lazy (`OWNS`, `FUNDED`, `SIGNER_OF`) si risolvono su richiesta, con cache, e non toccano il
fast path: un `eth_call` in piu' non deve mai finire dentro il loop dei blocchi.

Ordine consigliato: Step 1 -> Step 3 (TVL) -> **grafo** -> Step 4 (scoring) -> Step 5.
Il grafo prima dello scoring, perche' il rischio di cluster e' un input dello score, non un
suo output.
