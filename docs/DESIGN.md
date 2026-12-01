# Blockchain Audit AF — Documento di design

Documento capstone: consolida visione, architettura, capacità **verificate**,
limiti e roadmap dello strumento. È il punto d'ingresso per capire il progetto;
i dettagli stanno in `ARCHITECTURE.md`, `MULTICHAIN.md`, `AGENTIC_DESIGN.md`,
`VULNERABILITIES.md`, `EXISTING_TOOLS.md`, `ETHICS.md`.

## 1. Visione e principio

Uno strumento agentico che **trova vulnerabilità negli smart contract e le prova**,
su più blockchain. Il principio che governa ogni scelta:

> **L'LLM propone, la macchina dispone.** Nessun finding è "confermato" finché un
> test eseguibile non lo dimostra con un'invariante oggettiva (profitto/impatto).

Questo abbatte il problema numero uno degli auditor automatici basati su LLM: i
falsi positivi. Il ragionamento genera ipotesi; strumenti deterministici
(Slither, Foundry, cargo, fuzzer) le validano o le scartano.

## 2. Architettura

```
COLLECTOR → STATIC → PLANNER → TRIAGE → ┬─ POC LOOP ──┐
 on/file    rilievi   piano     ipotesi │  (exploit)   ├─→ VERIFIER → REPORT
                                         └─ FUZZING ────┘   (cancello)   md+json
```

- **Collector**: sorgente verificato (Etherscan/Sourcify) o file locale; stato on-chain.
- **Static**: Slither + detector a pattern; per le non-EVM, detector per famiglia.
- **Planner** (deterministico): dai rilievi genera un piano mirato, ordinato per gravità.
- **Triage** (LLM): ipotesi strutturate guidate dalla knowledge base.
- **Due fonti dinamiche indipendenti**:
  - **PoC loop**: l'LLM scrive un exploit, lo esegue, legge l'errore, corregge, ripete.
  - **Fuzzing/invarianti**: si definisce una proprietà e il fuzzer cerca la sequenza che la rompe.
- **Verifier** (deterministico): accetta un finding solo con profitto reale e senza cheatcode.
- **Reporter**: unisce tutto in Markdown + JSON.

### Multi-chain per adattatori
Lo scheletro resta fisso; cambia solo l'**adattatore** che parla con la chain,
scelto in base alla **famiglia di motore** (`chains.py` → `adapters/`):

```
Pipeline ─┬─ EVM     (Ethereum, BNB, Base, Avalanche, Arbitrum, OP, Polygon)
          ├─ TVM     (Tron)
          ├─ SVM     (Solana)
          ├─ Move    (Aptos, Sui)
          └─ Wasm    (NEAR, CosmWasm/Injective)
```

## 3. Matrice delle capacità (stato reale, verificato)

| Famiglia | Statica | Dinamica | Prova eseguita dal vivo |
|---|---|---|---|
| **EVM** | ✅ 98 classi (Slither+pattern) | ✅ **fork reale** (Foundry, anche contratti live) | Ethernaut *Fallback*: takeover+drain; `validateInstance`=true su fork Sepolia |
| **Solana (SVM)** | ✅ catalogo+detector | ✅ **runtime SVM** + **fork locale** (litesvm) | takeover senza firma (runtime); SPL Memo clonato da mainnet ed eseguito offline (fork) |
| **NEAR (Wasm)** | ✅ catalogo+detector | ✅ **logica** (`cargo test`) | overflow silenzioso in release dimostrato |
| **Aptos/Sui (Move)** | ✅ catalogo+detector | ⬜ runtime: CLI Move non scaricabile qui | — |
| **Tron (TVM)** | ✅ riusa detector EVM | ⬜ runtime: toolchain Tron | — |

Copertura vulnerabilità EVM: **98 classi** (53 statiche, 37 dinamiche, 8 blockchain),
più cataloghi dedicati per SVM/Move/Wasm/TVM.

## 4. Mappa dei componenti

| Componente | Modulo |
|---|---|
| Collector | `collector/` |
| Static (EVM) | `static/slither_runner.py`, `static/patterns.py` |
| Static (non-EVM) | `static/multichain_patterns.py` |
| Knowledge base | `knowledge/catalog.json` + `knowledge/{solana,move,near_wasm,tron}.json` |
| Planner | `agents/planner.py` |
| Triage (LLM) | `agents/triage.py`, `agents/llm.py` |
| PoC loop (LLM) | `agents/poc.py` |
| Fuzzing/invarianti | `agents/fuzzer.py` |
| Executor EVM | `executor/foundry.py` |
| Executor Rust/SVM | `executor/cargo_runner.py` |
| Verifier | `verifier/invariant.py` |
| Reporter | `reporter.py` |
| Chain registry / adapters | `chains.py`, `adapters/` |
| Orchestratore | `pipeline.py`, CLI `cli.py` |

Test: **38** automatici verdi (+1 SVM opt-in con `BAAF_SVM_TEST=1`).

## 5. Decisioni di design e tradeoff

- **Verifica come cancello, non come etichetta.** Un test che "passa" non basta: il
  verifier controlla profitto reale e vieta i cheatcode che falsificano l'esito.
- **Due fonti dinamiche** (PoC mirato + fuzzing) perché colgono bug diversi: il PoC
  prova un'ipotesi precisa, il fuzzing scopre sequenze impreviste.
- **Adattatori per famiglia di motore**, non per singola chain: tutte le EVM
  condividono un adattatore; aggiungere una chain EVM è configurazione, non codice.
- **Statica a pattern con rimozione commenti**: un controllo "manca X" non deve
  essere soddisfatto da X citato in un commento (bug reale trovato e corretto).
- **Dinamico Rust via `cargo` + crates.io**: ha permesso Solana/NEAR senza dipendere
  da GitHub né da platform-tools; per Solana si arriva al runtime SVM con
  `solana-program-test` (nessun BPF, nessun validator esterno).

## 6. Limiti onesti e vincoli d'ambiente

- **Logica di business**: i bug economici più costosi richiedono di modellare
  l'intento del protocollo; l'automazione aiuta ma non sostituisce l'auditor umano.
- **Cross-protocollo**: gli exploit che combinano più protocolli restano frontiera.
- **Move/Tron dinamici**: non conclusi perché le toolchain native (CLI Move, TronBox)
  **non sono scaricabili in questo ambiente** (GitHub ristretto ai repo collegati;
  attach di repo di terzi negato; il clone in lettura dà solo git). Scelta non
  tecnica ma di accesso: la via resta documentata (build della CLI dal sorgente).
- **Contratti solo-bytecode** (niente sorgente verificato): copertura ridotta.
- **Ambiente effimero**: le toolchain installate (Foundry, cache cargo) vivono
  quanto la sessione; per riusarle serve uno script di avvio.

## 7. Roadmap

1. ✅ ~~Solana fork locale (codice + stato + attacco)~~ **FATTO (cerchio chiuso)**:
   `run_fork_svm` clona il bytecode; `run_fork_svm_state` clona lo stato reale;
   `run_fork_svm_exploit` clona **programma + stato insieme** ed esegue la transazione
   d'attacco con verifica di invariante, tutto offline in litesvm. ✅ **Builder di
   istruzioni tipizzato** (es. spl-token) via `extra_dev_deps`: le transazioni si
   compongono con i costruttori tipizzati dell'ecosistema, non con byte grezzi
   (verificato con un flusso SPL Token completo).
2. **Move/Tron runtime**: abilitare le toolchain native dove scaricabili (o build da sorgente).
3. **Fuzzing/symbolic come consensus**: aggiungere Echidna/Halmos come terza fonte EVM.
4. **Memoria + RAG** su exploit storici (DeFiHackLabs, Solodit) per guidare triage/PoC.
5. **Repair agent**: proporre patch e validarle rieseguendo il PoC (che deve fallire).
6. **Benchmark harness** (SmartBugs, DeFiHackLabs) per misurare recall e falsi positivi.

## 8. Sicurezza e uso responsabile

Strumento **dual-use**. Uso consentito: contratti propri, testnet, CTF (Ethernaut,
Damn Vulnerable DeFi), bug bounty con scope, ricerca su codice pubblico. Su un bug
reale in un contratto di terzi live: **responsible disclosure**, mai exploit. I PoC
girano in sandbox locali/fork, senza fondi reali e senza transazioni on-chain.
Dettagli in `ETHICS.md`.

---
*Blockchain Audit AF — scaffold didattico e ispezionabile. Uso autorizzato soltanto.*
