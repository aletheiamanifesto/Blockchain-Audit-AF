# Blockchain Audit AF

**Agentic Framework** per l'audit di smart contract: raccoglie codice on-chain,
lo analizza con strumenti statici, genera ipotesi di vulnerabilità con un LLM e
prova a **confermarle automaticamente** producendo un Proof-of-Concept eseguibile
con Foundry.

> ⚠️ **Uso autorizzato soltanto.** Audit su contratti di cui hai il permesso di
> fare security testing, bug bounty con scope esplicito, CTF (Ethernaut, Damn
> Vulnerable DeFi) e ricerca. Vedi [`docs/ETHICS.md`](docs/ETHICS.md).

---

## L'idea in una riga

> L'LLM **propone** le ipotesi, la macchina **dispone**: nessun finding è
> riportato se un test Foundry non lo dimostra con un'invariante oggettiva.

Questo cancello deterministico elimina la maggior parte dei falsi positivi tipici
degli auditor automatici basati su LLM.

> 📐 Per il quadro completo del progetto — architettura, capacità verificate,
> decisioni di design, limiti e roadmap — vedi **[`docs/DESIGN.md`](docs/DESIGN.md)**.

## Come funziona (la pipeline)

```
 COLLECTOR → STATIC → PLANNER → TRIAGE → POC LOOP → FUZZING → VERIFIER → REPORT
 on/file     Slither   piano     LLM→     LLM↔       invarianti  profitto?  md+json
            +regex    adattivo  ipotesi   Foundry    (Foundry)   /invariante
 [determ.]  [determ.] [determ.]  [LLM]    [LLM+exec]  [exec]      [determ.]  [determ.]
```

Due fonti dinamiche indipendenti: il **PoC mirato** (l'LLM costruisce un exploit
e lo prova) e il **fuzzing a invarianti** (Foundry cerca da solo una sequenza che
rompe una proprietà). Il **Report Generator** (`reporter.py`) unisce tutto in un
report Markdown + JSON.

1. **Collector** — scarica il sorgente verificato da Etherscan/Sourcify (o legge
   un file locale) e, se serve, lo stato on-chain via RPC. *Deterministico.*
2. **Static** — Slither (se installato) + un detector a **pattern regex** che
   funziona anche offline. Producono "hint" grezzi. *Deterministico.*
3. **Triage (LLM)** — legge codice + hint, guidato dalla **knowledge base di 98
   vulnerabilità**, e produce ipotesi strutturate in JSON `{tipo, funzione, riga,
   precondizioni, schema d'attacco}`.
4. **PoC loop (LLM + Foundry)** — ⭐ il cuore. L'agente scrive un test Foundry,
   lo esegue, **legge l'errore**, lo corregge e ripete (max N tentativi).
5. **Verifier** — non si fida del semplice "test passato": controlla che ci sia
   un'**asserzione di profitto reale** e che non siano usati cheatcode che
   falsificano il risultato (`vm.store`, `vm.etch`, `vm.mockCall`). *Deterministico.*
6. **Report** — solo i finding confermati, con PoC riproducibile (JSON + `.t.sol`).

I passi 1, 2, 4(esecuzione) e 5 sono deterministici; solo 3 e 4(scrittura) usano l'LLM.

## Copertura delle vulnerabilità (98 classi)

La knowledge base [`src/baaf/knowledge/catalog.json`](src/baaf/knowledge/catalog.json)
copre **98 classi**, ciascuna con segnali statici, detector Slither corrispondenti,
metodo di verifica dinamica, strategia PoC e correzione:

- **🔍 53 statiche** — reentrancy e varianti, access control, initializer/UUPS,
  delegatecall & collisioni di storage, scrittura storage arbitraria, firme
  (replay, malleabilità, ecrecover-zero, permit), overflow/cast, encode-packed,
  selfdestruct, proxy/upgrade (selector clash, __gap), assembly (bit sporchi,
  memory-safe), SWC classici (RTLO, typographical, C3, ecc.)
- **⚡ 37 dinamiche** — manipolazione oracolo spot/LP/virtual_price, flash loan,
  governance con flash loan, MEV/sandwich, slippage, ERC4626 inflation, donation
  attack, fee-on-transfer, hook ERC777/ERC721 reentrancy, liquidazioni, accrual,
  JIT liquidity, gas griefing, ecc.
- **⛓️ 8 blockchain** — verifica messaggi bridge, replay cross-chain, messenger
  L1↔L2, sequencer L2, reorg/finalità, contratti metamorfici, censura validatori.

Riferimento leggibile completo: [`docs/VULNERABILITIES.md`](docs/VULNERABILITIES.md)
(rigenerabile con `python scripts/gen_vuln_doc.py`).

---

## Come farlo funzionare (quickstart)

### 1. Prerequisiti

```bash
# Foundry — il motore di esecuzione dei PoC
curl -L https://foundry.paradigm.xyz | bash && foundryup

# Python 3.10+
python3 --version
```

### 2. Installazione

```bash
git clone https://github.com/aletheiamanifesto/Blockchain-Audit-AF.git
cd Blockchain-Audit-AF
python -m venv .venv && source .venv/bin/activate
pip install -e .                 # il framework + dipendenze
pip install -e ".[static]"       # opzionale: Slither
```

### 3. Configurazione

```bash
cp .env.example .env
```
Compila `.env`:
| Variabile | A cosa serve | Obbligatoria? |
|-----------|--------------|----------------|
| `ANTHROPIC_API_KEY` | triage + generazione PoC (LLM) | sì, tranne in `--static-only` |
| `ETHERSCAN_API_KEY` | scaricare il sorgente verificato | solo per `analyze <address>` |
| `RPC_URL_MAINNET` | fork testing e lettura stato | consigliata per `analyze` |
| `BAAF_MAX_POC_ATTEMPTS` | tentativi del loop PoC (default 4) | no |

### 4. Uso

```bash
# A) Analisi statica di un file locale — NON richiede API key né Foundry
baaf scan examples/vulnerable/Bank.sol --static-only

# B) Pipeline completa su un file locale (serve ANTHROPIC_API_KEY + Foundry)
baaf scan examples/vulnerable/Bank.sol

# C) Contratto verificato on-chain, con fork testing
baaf analyze 0xCONTRACT... --chain mainnet
```

I report finiscono in `reports/` (un JSON + un file `.t.sol` per ogni PoC confermato).

### 5. Prova senza niente da configurare

```bash
# vede subito i detector a pattern al lavoro, zero dipendenze esterne
baaf scan examples/vulnerable/UnprotectedVault.sol --static-only
```

### 6. Test

```bash
pip install -e ".[dev]"
pytest -q
```

---

## Struttura del progetto

```
src/baaf/
├── collector/    scraping: Etherscan + Sourcify + file locali
├── static/       slither_runner.py + patterns.py (regex offline)
├── knowledge/    catalog.json (98 vuln) + loader tipizzato
├── agents/       planner.py · triage.py · poc.py · fuzzer.py · llm.py
├── executor/     foundry.py (workspace effimero, fork testing)
├── verifier/     invariant.py (cancello anti-falsi-positivi)
├── reporter.py   Report Generator (Markdown + JSON da tutti gli stadi)
├── pipeline.py   orchestratore Planner→Static→Triage→PoC→Fuzzing→Report
└── cli.py        `baaf scan` / `baaf analyze`
examples/
├── vulnerable/   8 contratti didattici (uno per classe principale)
├── poc/          7 PoC di riferimento eseguibili con Foundry
└── invariant/    harness di fuzzing (invariant testing)
docs/   ARCHITECTURE · AGENTIC_DESIGN · VULNERABILITIES · EXISTING_TOOLS · ETHICS
scripts/gen_vuln_doc.py   rigenera docs/VULNERABILITIES.md dal catalogo
```

**Multi-chain:** il framework copre l'analisi **statica** su 5 famiglie di motore
— EVM, Solana (SVM), Aptos/Sui (Move), NEAR/CosmWasm (Wasm), Tron (TVM) — con
cataloghi e detector dedicati instradati per famiglia. Sul **dinamico**: EVM
completo (Foundry fork, anche su contratti live), **Solana con runtime SVM reale**
(`solana-program-test`: istruzioni+account, senza GitHub), e tier di logica via
`cargo test` per Rust. Dettagli e stato in [`docs/MULTICHAIN.md`](docs/MULTICHAIN.md).

Il **Planner agent** (`agents/planner.py`) genera un piano di audit adattivo dai
segnali statici (quali classi approfondire, in che ordine, con o senza PoC) ed è
la spina dorsale su cui si innesta il ragionamento LLM. Per lo stato completo del
design multi-agente e la roadmap vedi [`docs/AGENTIC_DESIGN.md`](docs/AGENTIC_DESIGN.md).

I PoC di riferimento in [`examples/poc/`](examples/poc/) coprono reentrancy,
access control, delegatecall/storage collision, ERC4626 inflation, signature
replay, DoS push-payment e manipolazione oracolo. Vedi [`examples/README.md`](examples/README.md).
Tutti e 7 **verificati `[PASS]`** con Foundry 1.5.1 (`forge test --match-path "examples/poc/*"`).

## Stato e limiti

MVP / scaffold didattico. I moduli deterministici (collector, static, executor,
verifier) sono funzionanti e testati; gli agenti LLM sono implementati ma vanno
affinati un tipo di vulnerabilità alla volta. **Non trova 0-day in codice già
auditato di produzione**: la logica di business e gli exploit cross-protocollo
restano difficili. Serve a imparare il ciclo e ad automatizzare il lavoro
ripetitivo del triage.

Progetti affini da cui prendere spunto: [`docs/EXISTING_TOOLS.md`](docs/EXISTING_TOOLS.md).

## Licenza

MIT. Vedi [`LICENSE`](LICENSE).
