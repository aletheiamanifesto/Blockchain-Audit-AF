# scout — il cerchio chiuso: scraping → store → API → feedback

Guida operativa del transport layer (`store/` + `emit/` + `api/`) e di come si aggancia
al fast-path di detection. **Read-only, detection + report**: scout scopre, classifica,
persiste e serve i finding; non costruisce né esegue transazioni.

```
  chain ──(scrape)──▶ fast-path ──▶ Finding ──(store_sink)──▶ store (upsert, dedup)
                                                    │                 │
                                                    ▼                 ▼
                                             outbox event        GET /findings
                                                    │             (filtri)
                                                    ▼                 │
                                             Redis Stream ──▶ consumer esterno
                                                                      ▲
                                             POST /feedback ──▶ scout calibrate
```

## 1. Scraping → store

Persisti i finding mentre scansioni. `--store` usa `SCOUT_STORE` (default `sqlite`):

```bash
# backfill di un range, persistendo nello store (e su Redis se REDIS_URL è settato)
python -m scout.cli backfill --chain base --blocks 200 --store

# streaming continuo real-time su tutte le chain del registro
python -m scout.cli watch --chains base,ethereum,arbitrum,optimism,bsc,polygon \
    --discover logs --poll 12 --out out/live.jsonl --verbose
```

Backend: `SCOUT_STORE=sqlite` (dev/test, `SCOUT_SQLITE_PATH`) oppure `SCOUT_STORE=postgres`
(`SCOUT_DB_URL=postgresql+psycopg://…`). Stesse semantiche sui due backend. In produzione
applica lo schema con alembic: `alembic upgrade head`.

## 2. Store: upsert, dedup, outbox

- `scout_findings` — un record per `finding_id` (upsert; `revision` incrementale). Campi
  filtrabili estratti in colonna (`score`, `chain_id`, `address`, `family_key`, `bucket`)
  + `payload` JSON. Indici: `(score↓, created_at↓)`, `(chain_id, address)`, `(family_key)`.
- `scout_events` — **outbox**: `emit_finding` scrive finding + evento nella stessa
  transazione; la pubblicazione su Redis è fuori e marca `published_at`. Un crash tra
  commit e publish non perde nulla: lo sweeper `publish_pending()` ripesca gli eventi
  con `published_at IS NULL` e `attempts < N`.
- **Dedup a 3 livelli**: `skeleton_hash` (Redis `SET NX`, 30g, produttore) · `finding_id`
  (unique PK, store) · `event_id` (Redis `SET NX`, 24h, consumer idempotente su restart).

## 3. API di lettura

```bash
python -m scout.cli serve --host 127.0.0.1 --port 8000
```

- `GET /findings?min_score=&chain=&since=&bucket=&limit=&offset=` — ordinati per score↓.
  `min_score` e `bucket` sono **assi distinti**: le regole `ALWAYS_ALERT` (R01/R06/R10)
  forzano `bucket=alert` a prescindere dallo score, quindi per "gli alert" usa
  `?bucket=alert`, non `?min_score=N`.
- `GET /findings/{finding_id}` — il finding completo (404 se assente).
- `POST /findings/{finding_id}/feedback` — `{decision, outcome?, notes?}`.
- `GET /healthz` — totali, profondità coda outbox, conteggi per chain.

Consumer minimale da Redis: [`examples/redis_consumer.py`](../examples/redis_consumer.py).

## 4. Feedback → calibrazione (esiti reali)

```bash
python -m scout.cli calibrate            # TP/(TP+FP) per regola dai feedback nello store
```

Sotto `--min-samples` (default 5) la regola è `insufficient` e la confidence **non** viene
promossa: niente valore inventato quando i campioni scarseggiano.

## 5. Validazione end-to-end (dati live)

Un test read-only di 1 ora su 8 chain → 3.722 deployment analizzati, 1.738 eventi di
finding. Caricati nello store via `store_sink`: **1.562 finding unici** (il dedup
`finding_id` ha fatto l'upsert; 1.738 eventi in outbox). L'API ha servito 1.562 finding,
`?bucket=alert` → 66, `GET /findings/{id}` e `POST /feedback` ok. Il cerchio gira.

## 6. Deep stage offline: ABI dal bytecode (evmole)

Il fast path nomina una condizione con una firma nota (es. `transferFrom` con `from`
arbitrario). Il deep stage la rende **chiamabile** ricostruendo l'ABI dal bytecode
già on-chain, con [evmole](https://github.com/cdump/evmole): per ogni selettore
dispatchato ricava argomenti e mutabilità (`payable`/`view`/`nonpayable`).

```bash
# solo recupero ABI offline: niente baaf, niente chiavi, un eth_getCode per contratto
python -m scout.cli deep --in out/pick.jsonl --out out/pick.deep.jsonl --abi-only
```

Ogni segnale esce con `selector` valorizzato ed `evidence.abi` (`[{selector, signature,
arguments, state_mutability}]`, fonte `evmole`); il `deep.tool_findings` porta un blocco
`abi_recovery` con la superficie chiamabile. Le funzioni **non note** alle tabelle
(custom) restano chiamabili lo stesso: selettore e tipi vengono dal codice, il nome resta
`null`. È il passo che trasforma un finding da *sospetto* a *chiamabile*, a costo zero.

Senza `--abi-only`, dopo l'ABI gira anche il motore `baaf` (fork/source/PoC) **se
installato**. Se non lo è, `deep` non si ferma né mente: dice esattamente cosa manca
(es. `manca la dipendenza 'web3'` — non "verifica che `src` sia presente") ed emette
comunque l'output arricchito dall'ABI. Con `--no-abi` si salta il passo ABI.

## 7. Confine

scout è **read-only** sulla chain: scopre e classifica. La conferma dinamica di una
vulnerabilità (PoC su **fork** anvil) gira solo su indirizzi in-scope e **mai** contro
contratti live di terzi. Non esistono generazione di calldata d'attacco, exit-route,
stima di profitto o ponte a un executor: sono fuori ambito per scelta.
