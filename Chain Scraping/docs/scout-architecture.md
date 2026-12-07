# scout — motore di detection per bot whitehat

Modulo di scraping + fast detection di smart contract vulnerabili, progettato per essere
consumato da un bot whitehat esterno (analisi profonda, simulazione, rescue, alert).

Versione documento: 1.0 — rule set `2026.12.1`

> **Stato di implementazione (dicembre 2026).** Questo documento è un *target* di
> progetto: alcuni nomi di file qui sotto non corrispondono al codice. La mappa reale:
> il disassemblaggio e lo scoping per funzione sono in `fastpath/disasm.py` (non esistono
> `metadata.py` né `selectors.py`: i range per selettore sono già lì); le regole sono il
> monolite `fastpath/rules.py` (non un package `rules/`); l'amplificatore d'impatto dal
> codice è `fastpath/value_profile.py` (ex `capability.py`). Il transport layer è
> **implementato**: `store/` (SQLAlchemy, sqlite+postgres, migrazioni alembic), `emit/`
> (outbox + Redis Streams + dedup a 3 livelli), `api/` (FastAPI read-only + feedback). Il
> ciclo end-to-end (scrape → store → API → feedback → calibrazione) è descritto in
> **[`docs/service.md`](service.md)**. Il **deep stage** ha due passi: (1) recupero ABI
> *offline* dal bytecode via **evmole** (`deep/abi_stage.py` + `enrich/abi.py`) che riempie
> selettore, firma e mutabilità di ogni segnale e ne deriva un blocco **`capability`**
> (`enrich/capability.py`: effect/source/guard/time_class/confirm/entry, enum chiusi) —
> gira senza `baaf`, senza chiavi, con un solo `eth_getCode`; `deep --rules R14,…` forza
> l'arricchimento oltre i bucket DEEP/ALERT; (2) il motore `baaf` (fork/source/PoC) quando
> è installato e disponibile. Schema **v1.2** (additivo su v1.1): `signal.capability`,
> `signal.capability_reason`, `signal.function_source` (`heuristic`|`evmole`), `tvl.known`.
> Non esiste `docker/`; i test girano senza docker (`SCOUT_STORE=sqlite` + fakeredis). Le
> fasi *executor/exit-route/profittabilità* NON sono implementate per scelta: scout resta
> **read-only, detection + report** — `capability` descrive l'effetto, non costruisce
> calldata né stima profitto.

---

## 0. Principi di design (le decisioni che guidano tutto il resto)

1. **scout è read-only.** Nessuna chiave privata, nessuna transazione, nessun `eth_sendRawTransaction`.
   Tutto ciò che ha effetti collaterali (rescue, alert, escalation) vive nel bot whitehat.
   Questo è ciò che rende scout sicuro da eseguire h24 e semplice da testare in replay.

2. **Il contratto di integrazione è il codice, non la prosa.** Lo schema degli eventi è un
   modello Pydantic versionato (`scout/contract/schema.py`), esportato come JSON Schema e
   bloccato da golden test. Il bot whitehat importa il pacchetto *solo* per i tipi, oppure
   valida il JSON Schema. Mai parsing a mano.

3. **Detection e azione separate da un confine di processo.** scout produce finding; il bot
   consuma, decide, agisce. Nessuna callback sincrona: se il bot è giù, scout continua ad
   accumulare in coda e in Postgres.

4. **At-least-once in uscita, idempotente in ingresso.** Ogni evento ha `event_id` (ULID) e
   `finding_id` stabile. Duplicati possibili sul filo, impossibili nello stato: il consumer
   fa upsert su `finding_id`, non append.

5. **Il fast path non fa I/O non necessario.** Un blocco = 1 chiamata per il blocco + 1 per i
   receipt + 1 batch di `eth_getCode` + 1 batch di storage read + 1 multicall TVL.
   Nessun `eth_getTransactionReceipt` per-tx (il killer di throughput), nessuna chiamata a
   explorer nel fast path.

6. **Il falso positivo è il costo dominante.** Un bot whitehat che riceve 200 alert/ora li
   ignora tutti entro due giorni. Ogni regola statica è *selector-scoped* (analizza il corpo
   della funzione, non l'intero bytecode) e porta una `confidence` esplicita.

---

## 1. Architettura complessiva

```
                    ┌──────────────────────────── catene EVM ────────────────────────────┐
                    │  Ethereum · Base · Arbitrum · Optimism · BSC · Polygon · ...      │
                    └───────────────┬────────────────────────────────────────────────────┘
                                    │  WSS newHeads  (fallback: poll 2s)
                                    ▼
┌─────────────────────────────────────────── scout (processo 1: ingestor) ───────────────┐
│                                                                                        │
│  ingest/                                                                               │
│    heads.py          cursor per chain, reorg-safe, finality N blocchi                   │
│    block_reader.py   getBlockByNumber + getBlockReceipts  →  DeploymentRecord[]         │
│    factories.py      (opz.) debug_traceBlockByNumber callTracer → CREATE interni        │
│                                                                                        │
│         DeploymentRecord { chain, address, deployer, tx, block, code }                 │
│                                    │                                                   │
│  fastpath/  ── puro calcolo, nessun I/O dopo il fetch ──                              │
│    hashes.py     code_hash (keccak) + skeleton_hash (metadata/immutables strippati)     │
│    metadata.py   CBOR tail → solc version, ipfs/bzzr, "experimental"                   │
│    disasm.py     stream opcode con offset, PUSH data risolti                            │
│    selectors.py  dispatcher → {selector: [start,end]}  (range per funzione!)           │
│    proxy.py      1167 / 1967 / 1822 / 2535 / beacon / clone-with-immutables            │
│    rules/        ~12 regole, ognuna con severity + confidence + evidence               │
│    tvl.py        transfer dai receipt → token set → multicall balanceOf → prezzo        │
│    score.py      funzione pura → Score(value, bucket, components[])                     │
│                                                                                        │
│  emit/                                                                                 │
│    dedup.py   Redis SETNX su family_key + unique index su Postgres                      │
│    outbox.py  riga DB + XADD nella stessa transazione logica (sweeper per i falliti)    │
└───────────────┬───────────────────────────────────────┬────────────────────────────────┘
                │                                       │
        ┌───────▼────────┐                    ┌─────────▼──────────┐
        │  PostgreSQL    │                    │  Redis Streams     │
        │  state-of-truth│                    │  scout.findings    │
        │  findings      │                    │  scout.deep        │
        │  families      │                    │  scout.rescore     │
        │  events(outbox)│                    │  (consumer groups) │
        └───────┬────────┘                    └─────────┬──────────┘
                │  pull / backfill                      │  push
                │                                       ▼
                │                    ┌──────────────────────────────────────┐
                │                    │  BOT WHITEHAT (repo esistente)       │
                │                    │  consumer → triage → simulazione     │
                │                    │  → rescue / alert → feedback         │
                │                    └──────┬───────────────────────────────┘
                │                           │ POST /feedback {finding_id, outcome}
                ▼                           ▼
        ┌──────────────────────────────────────────────────────┐
        │ scout/api  (FastAPI, read-only + feedback)            │
        │  GET /findings?min_score=&chain=&since=               │
        │  GET /findings/{id}                                  │
        │  POST /findings/{id}/feedback   → calibrazione score  │
        │  GET /healthz  (lag per chain, coda, ultimo blocco)   │
        └──────────────────────────────────────────────────────┘

┌──────────────────────── scout (processo 2: deep worker) ───────────────────────────────┐
│  deep/queue.py     consumer group su scout.deep                                        │
│  deep/fetcher.py   Etherscan v2 / Sourcify / Blockscout  (source + ABI)                │
│  deep/sandbox.py   container docker: --network=none, 1 cpu, 1.5GB, timeout 120s        │
│  deep/slither.py   slither --json   (solo se source disponibile)                       │
│  deep/aderyn.py    aderyn --output json                                                │
│  deep/simulate.py  anvil --fork-url → prova di drain, ritorna calldata + importo        │
│  deep/enrich.py    stesso finding_id, stage="deep", schema v1 → upsert + emit           │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Perché due processi e non uno

Il fast path deve restare sotto il secondo anche quando Slither impiega 40 secondi o un
contratto va in timeout. Processi separati = il backpressure del deep path non tocca mai
l'ingestione. Scalano in modo indipendente: 1 ingestor per chain, N worker deep.

### Perché Postgres *e* Redis

- **Postgres** è la verità: chi ha già visto cosa, stato di ogni finding, outbox, feedback.
  Serve perché il bot whitehat deve poter fare `GET /findings?min_score=70&since=...` anche
  dopo un restart, e perché la deduplica per famiglia richiede una query (`count(*) where
  family_key = ...`), non un TTL.
- **Redis** è il trasporto: Streams con consumer group danno ack/retry/replay, cosa che
  pub/sub non dà. Un alert perso perché il bot era in deploy è un alert perso per sempre.

Se hai già Kafka/Redpanda, l'unica cosa che cambia è `emit/sink_kafka.py` (~40 righe):
lo schema dell'evento è identico. Kafka ha senso quando i consumer sono >3 o quando serve
retention lunga e replay storico; per un bot singolo è peso operativo senza ritorno.

### Confine con il bot whitehat

| Responsabilità | scout | bot whitehat |
|---|---|---|
| Rilevare deployment | ✔ | |
| Estrarre pattern statici | ✔ | |
| Stimare TVL | ✔ (stima grossolana) | ✔ (verifica, prezzo affidabile) |
| Analisi sorgente / Slither | ✔ (arricchimento) | ✔ (approfondimento, review umana) |
| Simulazione fork | ✔ (proof-of-drain) | ✔ (calldata definitiva, gas, bundle) |
| Scoring di priorità | ✔ | ✔ (può riscorare, il suo score vince) |
| Decisione di agire | | ✔ |
| Chiavi, transazioni, rescue | | ✔ |
| Alerting umano | | ✔ |

Regola pratica: **scout non decide mai "questo va salvato", decide "questo merita 5 secondi
di CPU del bot"**. Il `score` è un ordinamento, non un verdetto.

---

## 2. Struttura delle cartelle

Pensata per essere copiata dentro il repo esistente come sottopacchetto. Se il repo è
`whitehat/`, diventa `whitehat/scout/` senza toccare nulla di esistente.

```
scout/
├── pyproject.toml                  # solo se il repo non ha già un packaging unico
├── README.md                       # 1 pagina: come si avvia, come si consuma
├── docs/
│   ├── scout-architecture.md       # questo documento
│   ├── finding.schema.json         # generato, committato (contract test)
│   └── rules.md                    # catalogo regole: id, severity, rationale, FP noti
├── config/
│   ├── chains.yaml                 # per chain: rpc, ws, start_block, confirmations, ...
│   ├── rules.yaml                  # pesi, soglie, enable/disable per chain
│   └── tokens.yaml                 # watchlist per pricing + indirizzi Multicall3
├── scout/
│   ├── __init__.py                 # __version__, RULE_SET_VERSION
│   ├── config.py                   # pydantic-settings + loader YAML
│   ├── log.py                      # structlog JSON, correlation su finding_id
│   ├── chains/
│   │   ├── base.py                 # Protocol ChainAdapter (nuova chain = 1 file)
│   │   ├── evm.py                  # implementazione EVM (JSON-RPC batch, multicall)
│   │   ├── rpc.py                  # client aiohttp: batch, retry, rate limit, fallback
│   │   └── registry.py
│   ├── ingest/
│   │   ├── heads.py                # subscription + watchdog + reconnect
│   │   ├── block_reader.py         # block+receipts → DeploymentRecord
│   │   ├── factories.py            # trace callTracer (opzionale, per chain)
│   │   └── cursor.py               # checkpoint resumabile, reorg detection
│   ├── fastpath/
│   │   ├── code.py                 # getCode @ deploy block, EIP-170 checks
│   │   ├── hashes.py
│   │   ├── metadata.py             # CBOR: solc, ipfs, bzzr1, experimental
│   │   ├── disasm.py               # opcode + offset + PUSH data
│   │   ├── selectors.py            # dispatcher → range per funzione
│   │   ├── proxy.py
│   │   ├── tvl.py
│   │   ├── score.py
│   │   └── rules/
│   │       ├── base.py             # Rule protocol + RuleContext
│   │       ├── r01_unprotected_init.py
│   │       ├── r02_owner_setters.py
│   │       ├── r03_delegatecall.py
│   │       ├── r04_selfdestruct.py
│   │       ├── r05_tx_origin.py
│   │       ├── r06_proxy_admin.py
│   │       ├── r07_honeypot_token.py
│   │       ├── r08_weak_randomness.py
│   │       ├── r09_extcodesize_gate.py
│   │       ├── r10_arbitrary_call.py
│   │       ├── r11_unchecked_transfer.py
│   │       ├── r12_dust_privilege.py
│   │       └── registry.py          # elenco + hash del set → RULE_SET_VERSION
│   ├── deep/
│   │   ├── queue.py
│   │   ├── fetcher.py
│   │   ├── sandbox.py
│   │   ├── slither.py
│   │   ├── aderyn.py
│   │   ├── simulate.py
│   │   └── enrich.py
│   ├── contract/                    # ← l'unica cosa che il bot importa
│   │   ├── schema.py                # Finding, Signal, Tvl, Score, Envelope
│   │   ├── ids.py                   # finding_id / family_key / event_id
│   │   └── export.py                # `python -m scout.contract.export` → JSON Schema
│   ├── emit/
│   │   ├── sink_redis.py
│   │   ├── sink_webhook.py          # HMAC + retry + idempotency-key
│   │   ├── sink_pg.py
│   │   ├── outbox.py
│   │   └── dedup.py
│   ├── store/
│   │   ├── models.py                # SQLAlchemy 2.0: contracts, families, findings, events
│   │   ├── repo.py
│   │   └── migrations/              # alembic
│   ├── api/
│   │   ├── app.py
│   │   └── deps.py
│   └── cli.py                       # typer: run / backfill / replay / rules / export-schema
├── tests/
│   ├── fixtures/
│   │   ├── bytecode/                # .hex reali, uno per pattern (vedi §8)
│   │   └── findings/                # golden JSON
│   ├── test_disasm.py
│   ├── test_selectors.py
│   ├── test_rules_*.py
│   ├── test_score.py
│   ├── test_schema_golden.py        # rompe se il contratto cambia
│   └── test_replay.py               # 200 blocchi reali → snapshot dei finding
└── docker/
    ├── Dockerfile.scout
    ├── Dockerfile.deep               # slither + aderyn + foundry + solc
    └── compose.yaml
```

Nota su `contract/`: è deliberatamente **senza dipendenze interne** (solo pydantic +
`eth_utils`). Il bot whitehat può fare `from scout.contract.schema import Finding` senza
tirarsi dietro `aiohttp`, `redis`, `sqlalchemy`.

---

## 3. Comunicazione con il bot whitehat

### 3.1 Tre canali, un solo schema

| Canale | Uso | Garanzia |
|---|---|---|
| Redis Stream `scout.findings` | push in tempo reale al bot | at-least-once, ack, replay |
| `GET /findings` | pull per backfill, restart, dashboard | consistente (Postgres) |
| `POST` webhook (opz.) | se il bot non parla Redis | at-least-once + `Idempotency-Key` |

Lo stesso oggetto `Finding` viaggia su tutti e tre. Il bot non deve avere tre parser.

### 3.2 Envelope

```json
{
  "schema": "scout.finding.v1",
  "event_id": "01JCG7YQ8K3M9P0R2S4T6V8W0X",
  "finding_id": "0x9f2c...a1",
  "revision": 1,
  "stage": "fast",
  "emitted_at": "2026-12-02T14:31:07.412Z",
  "chain": { "id": 8453, "name": "base", "block": 21840123, "block_hash": "0x..", "finality": "head" },
  "contract": {
    "address": "0x1234...",
    "deployer": "0xabcd...",
    "factory": null,
    "tx_hash": "0x...",
    "code_hash": "0x...",
    "code_hash_skeleton": "0x...",
    "size_bytes": 4821,
    "compiler": "0.8.24",
    "verified": false,
    "proxy": { "kind": "eip1967", "implementation": "0x...", "admin": "0x...", "upgradeable_by": "0x..." }
  },
  "signals": [
    {
      "rule_id": "R01_UNPROTECTED_INIT",
      "severity": "critical",
      "confidence": 0.86,
      "title": "initialize() senza access control su proxy upgradeable",
      "function": "initialize(address,uint256)",
      "selector": "0xc4d66de8",
      "evidence": {
        "selector_has_caller_check": false,
        "function_writes_storage": true,
        "proxy_kind": "eip1967",
        "opcode_offsets": [412, 418, 455]
      }
    }
  ],
  "tvl": {
    "usd_estimate": 142300.0,
    "confidence": "medium",
    "method": "receipt_transfers+multicall",
    "assets": [
      { "token": "0x4200...0006", "symbol": "USDC", "amount": "142301.55", "usd": 142301.55 }
    ]
  },
  "score": {
    "value": 82.4,
    "bucket": "alert",
    "rule_set_version": "2026.12.1",
    "components": [
      { "name": "pattern", "value": 51.6, "note": "R01 critical 85 × conf 0.86, +25% R03" },
      { "name": "tvl_factor", "value": 1.25, "note": "$142k" },
      { "name": "exploitability_factor", "value": 1.0, "note": "permissionless" },
      { "name": "freshness_factor", "value": 1.0, "note": "0.4 min dal deploy" },
      { "name": "penalties", "value": 0.0, "note": "" }
    ]
  },
  "dedup": { "family_key": "0x7d1e...", "first_of_family": true, "occurrences": 1 },
  "deep": null,
  "links": { "explorer": "https://basescan.org/address/0x1234..." }
}
```

### 3.3 Regole di contratto (vincolanti)

1. **Additivo, mai distruttivo.** Entro `v1` si aggiungono campi, non si rinominano e non
   si cambia tipo. Cambio di semantica → `v2`, e per un periodo si emettono entrambi.
2. **Il consumer ignora i campi sconosciuti.** `Finding.model_config = ConfigDict(extra="ignore")`.
3. **`finding_id` è stabile e derivato**, non casuale:
   `finding_id = "0x" + sha256(f"{chain_id}:{address}:{rule_id}")[:16]`.
   Stesso contratto + stessa regola = stesso id, per sempre, anche dopo un re-emit.
4. **`event_id` è un ULID**, ordinabile per tempo, e identifica *la consegna*, non il finding.
   Un finding riscorato è lo stesso `finding_id` con `revision` incrementata.
5. **`stage`** ∈ {`fast`, `deep`, `rescore`}. Il bot fa upsert su `finding_id`: un finding
   `fast` che arriva poi `deep` è un arricchimento, non un nuovo alert.
6. **`finality`** ∈ {`head`, `confirmed`, `orphaned`}. Un `orphaned` è un evento valido che
   dice "annulla quello che ti ho mandato per questo blocco". Va emesso: i reorg su L2
   esistono e un rescue costruito su un blocco orfano è un rescue perso.

### 3.4 Schema SQL condiviso (se il bot preferisce il DB)

```sql
create table scout_findings (
  finding_id        text primary key,
  revision          int  not null default 1,
  chain_id          int  not null,
  address           bytea not null,
  block_number      bigint not null,
  block_hash        bytea not null,
  code_hash         bytea not null,
  family_key        bytea not null,
  stage             text not null,          -- fast | deep | rescore
  score             numeric(5,2) not null,
  bucket            text not null,
  severity          text not null,          -- max dei signal
  rule_set_version  text not null,
  tvl_usd           numeric(20,2),
  payload           jsonb not null,         -- l'evento completo
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);
create index on scout_findings (score desc, created_at desc);
create index on scout_findings (chain_id, address);
create index on scout_findings (family_key);
```

Il bot legge `payload` e non ricostruisce nulla da colonne sparse. Le colonne esistono solo
per filtrare e ordinare.

### 3.5 Idempotenza e deduplica (tre livelli, ognuno risolve un problema diverso)

| Livello | Chiave | Dove | Cosa evita |
|---|---|---|---|
| Famiglia di bytecode | `skeleton_hash` | Redis SETNX, TTL 30g | 10.000 clone dello stesso contratto = 10.000 alert |
| Contratto+regola | `finding_id` | unique index Postgres | doppio emit per lo stesso finding (crash/retry) |
| Consegna | `event_id` | consumer-side, set con TTL 24h | duplicati sul filo (at-least-once) |

Regola di emissione per famiglia:

```
if skeleton_hash è nuovo                    → emetti sempre (first_of_family=true)
elif tvl_usd > tvl_threshold_family         → emetti (la copia ha soldi veri)
elif proxy e implementation != quella nota  → emetti (l'impl è cambiata: nuova superficie)
else                                        → non emettere, incrementa occurrences
```

Questo è il punto che separa un detector usabile da uno che affoga il bot: su Base, una
singola factory può produrre migliaia di cloni identici in un'ora.

### 3.6 Webhook (se serve)

```
POST /scout/ingest
Content-Type: application/json
X-Scout-Signature: t=1764685867,v1=hex(hmac_sha256(secret, f"{t}.{body}"))
Idempotency-Key: <event_id>

200 → ack. 409 → già visto. 5xx/timeout → retry esponenziale 1s,2s,4s,...,5m (max 24h).
```
Firma con timestamp per evitare replay. Il retry vive nell'outbox, non in memoria: se scout
riparte, i non-consegnati si ritentano dal DB.

---

## 4. Flusso completo: dal blocco al finding

### 4.1 Sequenza (fast path)

```
 t+0ms    WSS newHeads → {number: n, hash: h}
          (watchdog: se l'ultimo head ha > 30s su una chain con 2s di blocco → riconnetti,
           e se il gap > 50 blocchi → backfill a blocchi, non a eventi)

 t+20ms   eth_getBlockByNumber(n, false)   ┐  in parallelo, stesso endpoint
          eth_getBlockReceipts(n)          ┘  (fallback: batch di getTransactionReceipt)

 t+60ms   filtro deployment:
            receipts[r].contractAddress != null          → CREATE top-level
            tx.to == null && receipts[r].status == 1      → idem (ridondanza)
            (opz.) trace: CREATE/CREATE2 interni da factory note

 t+80ms   eth_getCode(addr, n) in batch JSON-RPC (fino a 50 address per richiesta)
            - code == "0x"            → skip (precompile/EOA-like)
            - size > 24576             → flag EIP-170 (chain diverse da mainnet)
            - code_hash in hot cache   → salta l'analisi, riusa il risultato della famiglia

 t+150ms  analisi pura (nessun I/O, ~1-5ms per contratto):
            metadata → solc, ipfs, "experimental"
            disasm   → opcode stream
            selectors→ mappa {selector: (start,end)}
            proxy    → 1167 (pattern match sul bytecode), 1967/1822 (3 storage read, batch)
            rules    → signal[]
            tvl      → token set dai Transfer dei receipt + multicall balanceOf

 t+250ms  prezzo: cache Redis (hit ~0ms) | DexScreener batch (~150ms) | Chainlink (on-chain)
 t+300ms  score() → value, bucket, components
 t+320ms  dedup gate (Redis SETNX + eventuale query famiglia)
 t+340ms  persistenza: INSERT finding + INSERT event(outbox) in una transazione
 t+350ms  XADD scout.findings  →  mark event published
          se score >= deep_threshold → XADD scout.deep
```

**Budget**: p50 ~ 350-600 ms, p95 < 1.5 s. Su Base (2 s di blocco) significa essere
dentro il blocco successivo. Su Ethereum (12 s) è abbondante.

### 4.2 Deep path (asincrono)

```
XREADGROUP scout.deep (consumer group "deep", 1 msg alla volta)
  → fetch source: Etherscan v2 (multichain, 1 key) → Sourcify → Blockscout → null
  → se source:
        sandbox docker: slither --json  +  aderyn --output
        normalize: dedup per check-id, mapping su rule_id esistenti (R01..R12) + nuovi
        simulate: anvil --fork-url @ block → contratto attacker → importo estraibile, calldata
  → se !source:
        Panoramix/heimdall decompile (best effort) + solo euristiche bytecode
  → enrich: stesso finding_id, stage="deep", revision+1
     nuovi signal con line numbers, storage layout, exploit calldata, max_extractable_usd
  → score ricalcolato (con TVL più preciso + confidence più alta)
  → upsert + XADD scout.findings
```

Timeout duro 120 s per contratto, poi il finding resta `fast` e viene marcato
`deep.status="timeout"` (il bot sa che non c'è arricchimento, non resta appeso).

### 4.3 Rescore (il pezzo che quasi tutti dimenticano)

Un contratto appena deployato ha TVL ≈ 0. Il TVL vero arriva nei minuti successivi, quando
il pool viene creato e la gente compra. Se scori solo al deploy, **perdi esattamente i casi
interessanti**.

Job pianificato: per ogni finding con `score >= 40` e `tvl_confidence != high`, riscorа a
T+5m, T+1h, T+24h. Stesso `finding_id`, `stage="rescore"`, `revision++`. Emetti solo se
`|score_new - score_old| >= 10` o se il bucket è cambiato. Idempotente per costruzione.

### 4.4 Reorg

```
per ogni chain: confirmations N (mainnet 3, base 5, arbitrum 5, bsc 3)
il finding viene emesso subito con finality="head"
un job verifica a n+N che block_hash sia ancora canonico
  → se no: emetti {finding_id, finality:"orphaned", revision+1}
  → se sì: emetti {finding_id, finality:"confirmed"} solo se il bot lo richiede
           (configurabile: di default niente evento, il bot assume confirmed dopo N)
```

---

## 5. Sistema di scoring

### 5.1 Formula

```
score = clamp( pattern_score × tvl_factor × exploitability_factor × freshness_factor
               − penalties , 0, 100 )
```

Tutti i fattori sono nel payload (`components[]`), così il bot può spiegare perché ha
deciso di agire. Uno score non spiegabile non è affidabile in produzione.

### 5.2 pattern_score

```
per ogni signal:  s_i = severity_points × confidence
pattern_score = max(s_i) + 0.25 × Σ(s_j per j ≠ argmax)     [cap 100]
```

| severity | points | esempio |
|---|---|---|
| critical | 85 | `initialize()` non protetta su proxy con impl modificabile |
| high | 60 | `delegatecall` verso indirizzo controllabile; owner può bloccare i transfer (honeypot) |
| medium | 35 | `tx.origin` in funzione privilegiata; `selfdestruct` callable |
| low | 15 | `tx.origin` presente ma non in confronto di autorizzazione |
| info | 5 | proxy rilevato, compiler vecchio, codice non verificato |

La `confidence` per regola (0.3–1.0) è tarata su fixture: una regola che ha 20% di FP su
contratti verificati non può avere confidence 0.9, altrimenti lo score è rumore.

Il +25% sui signal secondari evita il caso "due vulnerabilità medie = una critica": resta
sotto, ma non viene ignorato.

### 5.3 Fattori

**tvl_factor** (piecewise, auditabile a occhio):

| TVL stimato | fattore |
|---|---|
| < $100 | 0.55 |
| < $1k | 0.75 |
| < $10k | 0.90 |
| < $100k | 1.05 |
| < $1M | 1.25 |
| ≥ $1M | 1.45 |

Sotto $100 il contratto è tecnicamente bucabile e praticamente inutile: 0.55 porta un
critical a 47, cioè "interessante ma non sveglio nessuno". È la scelta giusta.

**exploitability_factor**: permissionless 1.0 · role-gated 0.75 · richiede offchain/condizioni 0.6.
La differenza tra "chiunque può chiamare `initialize()`" e "solo l'admin può fare danno" è
tutta qui.

**freshness_factor**: <1h → 1.0 · <24h → 0.92 · <7g → 0.85 · oltre → 0.80.
Non è urgenza: è probabilità che nessuno l'abbia ancora toccato.

**penalties** (sottrattive, cap −25):
- famiglia già vista > 50 volte e mai escalata: −10
- implementazione dietro proxy nota e verificata (es. Safe singleton, OZ ERC1967Proxy): −15
- TVL non stimabile (`confidence: "none"`): −5 (e il bot lo sa dal campo, non dal numero)
- contratto verificato con source e nessun signal da Slither: −10 (solo in `stage="deep"`)

### 5.4 Bucket e soglie

| score | bucket | azione di scout |
|---|---|---|
| 0–29 | noise | solo DB, nessun evento (o stream `low` se abilitato) |
| 30–54 | watch | evento + digest giornaliero |
| 55–74 | deep | evento + enqueue deep path |
| 75–100 | alert | evento immediato + deep path prioritario |

Override che ignorano lo score (perché il pattern è una bomba a orologeria):
- `R01_UNPROTECTED_INIT` + proxy upgradeable + TVL > $10k → sempre `alert`
- `R07_HONEYPOT_TOKEN` + pair con liquidità > $50k → sempre `alert`
- `R02_OWNER_SETTERS` con `setTax`/`setMaxTx`/`blacklist` + owner EOA fresco → almeno `deep`

### 5.5 Calibrazione (la parte che rende lo score non-astrologia)

Lo score va misurato, non scelto. Procedura:

1. **Label set**: `DeFiHackLabs` (SunWeb3Sec) contiene centinaia di exploit con PoC e blocco
   di deploy. Per ognuno: replay del blocco → la regola scatta? con che score?
2. **Metriche**: `recall@75` (quanti hack reali avrebbero avuto score ≥75) e
   `FP/1000` (su 1000 contratti verificati e sani, quanti sopra soglia).
3. **Target MVP**: recall@75 ≥ 0.60, FP/1000 ≤ 20. Dopo 2 iterazioni: ≥ 0.75 e ≤ 8.
4. **Feedback loop**: il bot chiama `POST /findings/{id}/feedback` con
   `{decision: "rescued"|"ignored"|"false_positive", outcome: "...", notes: "..."}`.
   Un job settimanale ricalcola la `confidence` per regola con
   `TP/(TP+FP)` sui feedback. Lo score migliora da solo.

Senza questo loop, tra sei mesi avrai 40 regole e nessuna idea di quale funzioni.

---

## 6. Scelte tecnologiche (e cosa ho scartato)

| Scelta | Perché | Alternativa scartata |
|---|---|---|
| **Python 3.12 + asyncio** | l'ecosistema whitehat (Slither, eth-utils, foundry bindings) è Python; il carico reale è basso (Base: 2-50 create/blocco, ~1-25/s) | Rust: 20× più veloce su un collo di bottiglia che è la rete RPC, non la CPU. Costo di sviluppo 5×. |
| **JSON-RPC batch raw (aiohttp)** invece di `web3.py` | 1 round-trip per 50 `getCode`; `web3.py` fa una call per contratto e aggiunge middleware | `web3.py` solo per `eth_call` complessi, se serve |
| **`eth_utils` + `eth_abi`** | keccak, checksum, ABI encode/decode: non riscrivere crypto | — |
| **Postgres 16** | verità + outbox + query per famiglia + `jsonb` per il payload | SQLite: no concorrenza multi-processo, no `jsonb` |
| **Redis 7 Streams** | consumer group, ack, replay, `XAUTOCLAIM` per i worker morti | pub/sub (perde messaggi), Kafka (troppo per 1 consumer), RabbitMQ (ok ma un servizio in più senza vantaggio) |
| **Pydantic v2** | schema = codice = validazione = JSON Schema gratis | dataclass + jsonschema: due fonti di verità |
| **Slither + Aderyn** | Slither ha i detector maturi, Aderyn è 10-30× più veloce in Rust | solo Slither: lento ma sufficiente in MVP; aggiungere Aderyn per il volume |
| **Foundry/anvil per la simulazione** | fork + `forge script` = prova di drain riproducibile con block number | Tenderly (comodo, ma dipendenza esterna e costi; usalo come fallback) |
| **Docker per il deep path** | Slither esegue `solc` su input non fidato: isolamento obbligatorio | subprocess nudo: un `solc` che va in OOM porta giù il worker |
| **Etherscan v2 (multichain) + Sourcify** | una key per tutte le chain; Sourcify è gratis e senza rate limit aggressivo | un explorer per chain: 6 integrazioni da mantenere |
| **structlog JSON + Prometheus** | `finding_id` come correlation id, metriche di lag per chain | log testuali: inutili quando hai 5 chain |

### Dove sta il vero costo

Non è il parsing del bytecode (microsecondi). È:
1. **l'RPC** (rate limit, latenza, provider che mentono sull'archivio storico) → serve un
   provider con archive per il backfill e uno veloce per l'head, con fallback;
2. **i falsi positivi** (tempo umano del bot);
3. **il pricing del TVL** (un token senza liquidità non ha prezzo: serve `confidence`, non
   un numero inventato).

---

## 7. Piano di implementazione (MVP integrabile in ~2 settimane)

Ogni step è rilasciabile e verificabile da solo. Nessuno step richiede il successivo per
avere valore.

### Step 0 — Contratto (½ giornata)
- `scout/contract/schema.py` (Pydantic) + `ids.py` + `export.py`
- `docs/finding.schema.json` committato
- `test_schema_golden.py`: un finding completo serializzato deve combaciare col golden
- **Done quando**: il bot whitehat può fare `pip install -e ./scout` e validare un evento
  senza che scout esista ancora.

### Step 1 — Ingestione + hash (2 giorni)
- 1 chain (Base), WSS heads, `getBlockReceipts`, `getCode` batch
- `code_hash` + `skeleton_hash` + metadata CBOR
- emit di `stage="fast"` con `signals: []` e `score: 0`
- `scout backfill --from N --to M` (replay deterministico)
- **Done quando**: su 5.000 blocchi il conteggio dei deployment combacia con l'explorer
  (±2%), e un restart riprende dal cursore senza buchi né doppioni.

### Step 2 — Regole v1 (3-4 giorni)
- `disasm.py`, `selectors.py` (con range per funzione), `proxy.py`
- R01, R03, R04, R05, R06 + fixture reali per ognuna
- **Done quando**: ogni regola ha ≥3 fixture positive e ≥3 negative (contratti verificati
  sani che *non* devono scattare), e il tasso di FP sulle negative è 0.

### Step 3 — TVL (2 giorni)
- token discovery dai `Transfer` dei receipt già scaricati (costo zero)
- `Multicall3.balanceOf` batch + cache prezzi Redis (TTL 60s) + DexScreener
- pair detection (`getReserves`/`token0`/`token1`) per i pool
- **Done quando**: su 20 pool noti la stima è entro ±15% del valore reale, e il campo
  `confidence` è `high` solo quando lo è davvero.

### Step 4 — Scoring + dedup (1-2 giorni)
- `score.py` puro con `components[]`, `rules.yaml` con i pesi
- dedup per famiglia, soglie, override
- **Done quando**: `test_score.py` copre i 6 casi limite (tvl 0, tvl enorme, conf 0.3,
  penalties in saturazione) e la distribuzione su 10k contratti reali ha <2% nel bucket
  `alert` (altrimenti la soglia è sbagliata).

### Step 5 — Trasporto (1-2 giorni)
- `sink_redis` + `sink_pg` + `outbox` + `api` (findings, healthz, feedback)
- **Esempio consumer** (10 righe) da mettere nel repo del bot, come riferimento
- **Done quando**: kill -9 di scout a metà emissione non perde finding (sweeper ripubblica),
  e il consumer che si riavvia non processa due volte lo stesso `finding_id`.

### Step 6 — Deep path (3-4 giorni)
- coda, fetcher, sandbox Docker, Slither, enrich → `stage="deep"`
- **Done quando**: un finding `deep` porta `max_extractable_usd` e `exploit_calldata`
  prodotti da una fork reale, e un timeout non blocca la coda.

### Step 7 — Seconda chain + calibrazione (3 giorni)
- aggiungere chain = solo `chains.yaml` + un adapter se il RPC è esotico
- replay DeFiHackLabs, misura recall@75 / FP/1000, tuning `rules.yaml`
- dashboard: lag per chain, coda deep, distribuzione score, regole più attive

### Cosa NON è nell'MVP (e va bene così)
- Non-EVM (Solana): il modello di deployment è diverso, serve un adapter dedicato
- Fuzzing (Echidna/Medusa): lo fa il bot, non scout
- Decompilazione seria dei non verificati: best effort
- Front-running/rescue: fuori perimetro per definizione

---

## 8. Trappole note (quelle che costano giorni)

1. **Metadata hash = falsi "contratti nuovi".** Il CBOR in coda cambia con ogni build.
   Deduplica su `skeleton_hash` (metadata strippata), non su `code_hash`, altrimenti 500
   copie dello stesso token sembrano 500 famiglie.

2. **Gli immutables cambiano il bytecode.** Un contratto con `immutable` nel costruttore ha
   PUSH diversi nel runtime. Per raggruppare: confronta il bytecode con le regioni PUSH a
   dimensione variabile mascherate, non solo la coda.

3. **`to == null` non copre le factory.** Su Base e Arbitrum la maggioranza dei deploy è
   interna (CREATE da factory, CREATE2 per account astratti, Safe). Senza `callTracer`
   perdi la maggior parte del volume. Compromesso MVP: top-level + log noti
   (`ProxyCreation`, `ERC1167CloneDeployed`) e `callTracer` solo sui blocchi con >20 tx.

4. **`eth_getCode` al blocco di deploy richiede archivio.** Per il backfill serve un nodo
   archive (o provider). All'head qualsiasi nodo va bene: non mischiare i due path.

5. **`SELFDESTRUCT` dopo EIP-6780 non distrugge più il codice** se non nella stessa tx.
   Su mainnet/L2 post-Dencun il pattern è quasi sempre un falso positivo "critico":
   abbassa a `medium` sulle chain con EIP-6780 attivo (config per chain).

6. **`tx.origin` da solo non è una vulnerabilità.** Senza il confronto (`ORIGIN` + `EQ`/
   `XOR` con `CALLER`) nella stessa funzione è solo codice che legge l'origin. Serve
   l'analisi per range di funzione, non per contratto.

7. **`delegatecall` è ovunque.** OZ Proxy, multicall, router: se segnali ogni
   `DELEGATECALL` hai il 40% dei contratti. Conta solo se il target non è immutabile
   (cioè se arriva da storage o da calldata).

8. **I cloni EIP-1167 non hanno selectors né metadata.** 45 byte, nessun dispatcher. Il
   fast path deve risalire all'implementazione e analizzare *quella*, non il clone.

9. **`getReserves` mente per i pool V3/V4.** V3 non ha reserves: serve `slot0` + `liquidity`
   o il TVL dai balance. Non trattare "pool" come "V2 pair".

10. **Un token senza prezzo non vale zero.** Vale "sconosciuto". `tvl.confidence` deve
    essere `none|low|medium|high`, e lo score non deve trattare `none` come 0 (penalità −5,
    non `tvl_factor 0.55`).

11. **Il reorg su L2 è raro ma non impossibile**, e un rescue su blocco orfano è denaro
    perso. Emetti `finality="orphaned"`: costa 20 righe.

12. **Slither su input non fidato è una bomba.** `solc` può consumare GB e i `remappings`
    possono puntare a URL remoti: sandbox con `--network=none` (o solo l'RPC), memoria
    limitata, timeout duro.

---

## 9. Riepilogo in una frase

scout è un **ingestore di blocchi + un motore di regole sul bytecode che produce un oggetto
JSON versionato e idempotente**, con un deep path asincrono che arricchisce solo i casi che
meritano; il bot whitehat è l'unico che tocca le chiavi, e l'unica cosa che deve sapere di
scout è lo schema in `docs/finding.schema.json`.
