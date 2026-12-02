# Integrazione scout ⇆ baaf (deep stage)

Questo documento descrive come il fast path **scout** si aggancia al motore di
analisi profonda **baaf** (`src/baaf` nella stessa repo). È la realizzazione del
hook lasciato vuoto nell'MVP: il pacchetto `scout/deep/`.

## Il modello a due stadi

```
                  milioni di contratti                    pochi candidati
  blocchi ──► scout (FAST, bytecode) ──► bucket ──► scout/deep ──► baaf (DEEP)
              disasm · proxy · regole    NOISE          │          sorgente + statica
              scoring spiegabile         WATCH          │          + triage + PoC su fork
                                         DEEP  ─────────┘          + verifier anti-FP
                                         ALERT ─────────┘
```

- **scout** è economico e gira a flusso: nessun I/O dentro l'analisi, p95 < 1 s/blocco.
  Classifica ogni deployment in un bucket con uno score **spiegabile**.
- Solo i bucket **DEEP** e **ALERT** attraversano il ponte. Gli altri restano fast-path.
- **baaf** è costoso (fetch sorgente, Slither/regex, LLM, fork+PoC): va speso solo
  sui candidati che scout ha già isolato.

Lo schema `scout.finding.v1` aveva già previsto l'aggancio: `Finding.deep` è un
`DeepResult`. Il ponte si limita a popolarlo — nessuna modifica di schema.

## Il ponte: `scout/deep/`

| funzione | cosa fa |
|---|---|
| `should_deep(finding)` | `True` se il bucket è DEEP/ALERT |
| `run_deep(finding, cfg)` | esegue baaf e ritorna una **copia** arricchita del finding |
| `run_deep_many(findings, cfg, budget=N)` | batch, i più severi prima, con tetto |
| `deep_sink(cfg, out)` | sink async da passare a `scan(on_finding=...)` (inline) |
| `baaf_available()` | `True` se `baaf` è importabile |

`run_deep` non solleva mai: ogni errore finisce in `DeepResult.status`
(`ok` / `no_source` / `timeout` / `error`). Il finding originale non viene mutato;
la copia ha `stage=DEEP` e `revision+1`.

### Cosa fa `run_deep` passo-passo
1. mappa la chain scout → chiave baaf (`BAAF_CHAIN_MAP`, es. `ethereum`→`mainnet`);
2. `baaf.collector.fetch_source(addr, chain)` — Etherscan, poi **Sourcify** in fallback;
   sorgente assente → `status="no_source"` e stop;
3. sceglie l'RPC di fork: prima `cfg.rpc_map[chain]` (scout conosce già l'RPC di ogni
   chain), poi `baaf.config`;
4. `run_pipeline(source, static_only, fork_url, …)`: statica sempre, triage+PoC se
   c'è `ANTHROPIC_API_KEY` e `--deep` non è in `--deep-static`;
5. mappa l'esito in `DeepResult.tool_findings` (hint statici + PoC confermati);
6. **rescore**: se il verifier conferma un PoC, il bucket è promosso ad **ALERT**
   (componente `deep_confirmed` nello score, resta spiegabile).

### Promozione del bucket
Il deep stage è l'unico che può promuovere ad ALERT per *conferma*, non per sospetto:
un PoC che supera il verifier (asserzione di profitto reale, nessun cheatcode) è un
fatto riproducibile. Senza PoC confermato il bucket non cambia.

## Uso

```bash
# fast path + deep inline (solo statica, niente LLM/PoC)
python -m scout.cli backfill --chain ethereum --blocks 20 --emit --deep --deep-static

# fast path + deep completo (richiede ANTHROPIC_API_KEY e un RPC per il fork)
python -m scout.cli backfill --chain ethereum --blocks 20 --emit --deep

# deep offline su un jsonl già prodotto dal fast path (le più severe prima, con tetto)
python -m scout.cli deep --in out/findings.jsonl --out out/findings.deep.jsonl --budget 50

# matrice di copertura fast × deep
python -m scout.cli chains
```

Programmaticamente:

```python
from scout.deep import DeepConfig, deep_sink
from scout.pipeline import scan
cfg = DeepConfig(rpc_map={"ethereum": "https://ethereum-rpc.publicnode.com"})
await scan(chain, start, end, deep_sink(cfg, write_to_file))
```

## Copertura delle chain

`scout chains` incrocia la copertura fast-path (scout) con quella deep (famiglia
motore di baaf). Oggi:

| | fast (scout) | deep (baaf) |
|---|---|---|
| ethereum, base, arbitrum, optimism, bsc, polygon | ✅ bytecode | ✅ EVM (Foundry/Slither) |
| altre EVM nel registro baaf (avalanche, …) | aggiungere `ChainConfig` in `scout/cli.py` | ✅ EVM |
| non-EVM (Solana/SVM, Aptos/Sui/Move, NEAR/Wasm, Tron) | fast-path non ancora portato | adattatori baaf dedicati (`adapters/nonevm.py`) |

Il fast path è **bytecode-level e multi-chain EVM**: aggiungere una chain EVM =
aggiungere una riga `ChainConfig`. Il deep stage eredita tutte le chain che baaf
già gestisce.

## Velocità (misurata in questo ambiente)

Worker singolo, RPC pubblico (publicnode), senza cache:

| stadio | misura | note |
|---|---|---|
| fast path (ethereum L1) | **p50 ~149 ms/blocco**, p95 ~195 ms | ~400 blocchi/min; latenza dominata dai round-trip RPC batchati |
| deep — fetch+statica (no forge) | **~0,6 s/contratto** | Sourcify + pattern regex |
| deep — con triage LLM + PoC su fork | secondi–minuti/contratto | è il motivo del gate sui bucket |

Il collo di bottiglia del fast path è l'RPC, non la CPU: con un endpoint dedicato o
più worker il throughput scala quasi linearmente. Il deep stage è volutamente raro
(solo DEEP/ALERT) e con `budget` per tenere sotto controllo tempo e costo.

> Nota ambiente: alcuni host RPC sono soggetti all'allowlist del proxy
> (`ethereum-rpc.publicnode.com` raggiungibile; `base-rpc.publicnode.com` no in
> questo ambiente). Sourcify (`sourcify.dev`) è raggiungibile; `api.etherscan.io`
> richiede allowlist + API key.

## Confine d'uso

Early-warning difensivo e responsible disclosure. Il deep stage esegue i PoC solo
su stato **forkato o locale**, mai contro contratti live di terzi, e non emette
exploit pronti all'uso: `DeepResult` è una conferma riproducibile di una debolezza,
da segnalare, non da armare.
