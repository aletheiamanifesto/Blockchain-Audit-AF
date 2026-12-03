# NOTES — `effective_risk`

Mappa del repo per l'aggiunta del blocco `effective_risk` al finding. Tutto il
sistema interessato vive in `Chain Scraping/scout/` (il fast path); il deep stage
in `Chain Scraping/scout/deep/` + `src/baaf/`.

## Dove sono le cose

| Cosa | File | Note |
|---|---|---|
| Schema del finding (envelope) | `Chain Scraping/scout/contract/schema.py` | `Finding`, `Score`, `DeepResult`, enum `Confidence`, `Bucket`. `SCHEMA_VERSION="scout.finding.v1"`. Pydantic v2, `extra="ignore"`. |
| `finding_id` stabile | `Chain Scraping/scout/contract/ids.py` | `finding_id(chain_id, address, rule_id)` = sha256 troncato. **NON si tocca**: deve restare identico. |
| Scoring esistente | `Chain Scraping/scout/fastpath/score.py` | `score_finding(ScoreInput)->Score`, `bucket_for`, `TVL_STEPS`, `ALWAYS_ALERT_RULES`. Da NON riscrivere: `effective_risk` si aggiunge come componente/gate. |
| Disasm + dispatcher | `Chain Scraping/scout/fastpath/disasm.py` | `Disassembly.functions: {selector:(start,end)}`, `has_op(op,start,end)`. Base per `reachability.scope` e per capire se una funzione legge `CALLER`. |
| Regole statiche | `Chain Scraping/scout/fastpath/rules.py` | Pattern per-funzione (CALLER assente = non protetta). Riuso per `reachability.entry`. |
| Capability dal bytecode | `Chain Scraping/scout/fastpath/capability.py` | Selettori token/custody/movers/defi. Base per `value_path.value_kind`/`moves_value`. |
| Lettura blocco/receipt/log | `Chain Scraping/scout/ingest/block_reader.py` | `read_block_logs` -> receipt con `logs`. I `Transfer` sono gia' qui: base per `value_path` senza I/O extra. |
| Stima valore/saldi | `Chain Scraping/scout/enrich/tvl.py` | `estimate_tvl` (snapshot saldi, stablecoin->USD). Base per `max_outflow_estimate`/`outflow_basis` e per `size_factor`. |
| Pipeline + emissione | `Chain Scraping/scout/pipeline.py` | `analyze_deployment` costruisce il `Finding`; `scan(on_finding=...)` emette. Punto in cui popolare `effective_risk` (path puro, zero I/O). |
| Deep stage / fork | `Chain Scraping/scout/deep/bridge.py` | Unico punto con fork/simulazione, gia' fuori dal path per blocco. Qui va la simulazione (lazy, cache per `(chain,address,revision)`) per `atomicity`/`guards`. |
| RPC disponibili | `Chain Scraping/scout/chains/evm.py` | `head, block, receipts, receipts_fallback, code, code_many, proxy_storage`. Nessun `eth_call` nel path caldo: i saldi batch (Multicall3) restano lazy/cachati. |
| Test & fixture | `Chain Scraping/tests/` | `test_fastpath, test_capability, test_rules_attackability, test_codekind, test_deep_bridge, test_graph`. **Nessuna** fixture bytecode su file: va creata `tests/fixtures/bytecode/`. |
| HTTP / feedback | — | **Non esiste** un server. Esiste solo il modello `Feedback` in schema.py. Lo step 4 sara' una funzione pura + sottocomando CLI, non un web server (fuori scope). |

## File che toccherò (con motivazione)

- `Chain Scraping/scout/contract/schema.py` — aggiunge `Observation`, `Evidence`,
  `EffectiveRisk` e i suoi sotto-modelli; campo `Finding.effective_risk` (nullable,
  additivo); bump `SCHEMA_VERSION` a `scout.finding.v1.1` (minor, compatibile).
- `Chain Scraping/scout/contract/effective_risk_config.py` *(nuovo)* — config
  versionata: `class_prior`, pesi, `BLOCKING`, `REF_TVL`, soglie dei bucket.
  Niente valori hardcoded sparsi nel codice.
- `Chain Scraping/scout/fastpath/effective_risk.py` *(nuovo)* — popolamento dei
  campi (path puro) + gate `eligible` + formula moltiplicativa con `components[]`.
- `Chain Scraping/scout/pipeline.py` — chiama il popolamento e allega
  `effective_risk` al `Finding` (zero I/O: solo dati gia' in mano).
- `Chain Scraping/scout/deep/bridge.py` — popola `atomicity`/`guards` dalla
  simulazione su fork (lazy, cache), fuori dal path per blocco.
- `Chain Scraping/scout/fastpath/score.py` — aggiunge `effective_risk.value` come
  **componente** dello score e come gate; i fattori vecchi restano leggibili.
- `Chain Scraping/scout/calibration.py` *(nuovo)* — ricalcolo confidence da
  TP/(TP+FP) sui feedback; usato dal sottocomando CLI `feedback`.
- `Chain Scraping/scout/cli.py` — sottocomando `feedback` + ri-export del JSON Schema.
- `Chain Scraping/schema/finding.schema.json` *(nuovo)* — JSON Schema esportato e committato.
- `Chain Scraping/tests/test_effective_risk_*.py` *(nuovi)* — golden + positivi/negativi
  per ogni parametro + determinismo + replay di calibrazione.
- `Chain Scraping/tests/fixtures/bytecode/*` *(nuovi)* — un contratto per pattern
  (positivi) + contratti sani verificati (negativi, obbligatori).

## Invarianti da non rompere

1. `finding_id` identico per ogni finding gia' emesso (nessun input nuovo nella sua derivazione).
2. Envelope additivo: `effective_risk` nullable con default `None`; i payload vecchi
   restano validi e leggibili (consumer con `extra="ignore"`).
3. Valore sconosciuto = `null` + `confidence: none`. Mai `0`, mai default ottimistici.
4. Path di analisi puro: hash/metadata/disasm/selector/proxy/regole/score/effective_risk.
   Fork e `eth_call` solo fuori dal path per blocco, con timeout e cache.
5. `eligible=false` per dato mancante e `eligible=false` per guardia attiva sono
   casi diversi: entrambi elencati in chiaro in `blocking_reasons`.

## Ordine dei commit (come da specifica)

1. schema + golden test (+ JSON Schema esportato)
2. popolamento dei campi (path puro) + popolamento atomicity/guards da fork (lazy)
3. gate + formula + config versionata + integrazione nello score
4. migrazione/compatibilita' + feedback (funzione + CLI)
5. fixture + calibrazione (recall@75, FP/1000)
