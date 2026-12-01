# Estensione multi-chain

Principio: **la pipeline resta fissa** (Planner → Static → Dynamic → Report),
cambia solo l'**adattatore** che parla con la chain. Un adattatore incapsula tre
cose: come recuperare il codice, come analizzarlo staticamente, se/come collaudarlo
dinamicamente. Il registro delle chain (`src/baaf/chains.py`) associa ogni chain a
una **famiglia di motore**, e `src/baaf/adapters/` fornisce l'adattatore per famiglia.

## Famiglie di motore e stato

| Famiglia | Chain | Linguaggio / VM | Statica | Dinamica |
|---|---|---|---|---|
| **EVM** | Ethereum, **BNB Chain**, **Base**, Avalanche C-Chain, Arbitrum, Optimism, Polygon, Shardeum | Solidity / EVM | ✅ Slither+pattern (98 classi) | ✅ Foundry fork |
| **TVM** | **Tron** | Solidity / TVM | ✅ riusa detector EVM | ⬜ toolchain Tron (TronBox) |
| **SVM** | **Solana** | Rust / Sealevel | ✅ catalogo+detector SVM | ✅ **runtime SVM** (`solana-program-test`) + **fork locale** (litesvm, bytecode mainnet) |
| **Move** | **Aptos**, **Sui** | Move / MoveVM | ✅ catalogo+detector Move | ⬜ toolchain Move (gated) |
| **Wasm** | **NEAR**, Injective (CosmWasm) | Rust / Wasm | ✅ catalogo+detector Wasm | 🟡 logica via `cargo test` (runtime: SDK NEAR/CosmWasm) |

**Stato attuale:**
- **Statica**: reale su **tutte** le famiglie (cataloghi `knowledge/<fam>.json` +
  detector `static/multichain_patterns.py`, instradati dagli adattatori).
- **Dinamica**:
  - **EVM**: completa (Foundry fork, anche su contratti live).
  - **Solana (SVM)**: **runtime reale** via `solana-program-test` (crates.io, nessun
    GitHub, nessun BPF): esegue istruzioni e account nel runtime Solana. Verificato
    su un takeover senza controllo firma (`examples/multichain/solana/svm_takeover.rs`).
    Vedi `adapters/nonevm.py::run_dynamic_svm` (usa una `cache_dir` per non
    ricompilare lo stack Solana ogni volta).
  - **Solana fork locale**: `adapters/nonevm.py::run_fork_svm` + `executor/svm_fork.py`
    clonano il **bytecode di un programma reale** dalla mainnet (RPC, read-only) e lo
    eseguono **offline** in litesvm — l'equivalente del fork EVM. Verificato clonando
    SPL Memo ed eseguendolo in locale (`examples/multichain/solana/svm_fork_memo.rs`).
  - **Solana fork di stato**: `run_fork_svm_state` clona anche gli **account di stato
    reali** (dati on-chain) nel SVM locale, non solo il programma. Verificato clonando
    il mint USDC e leggendone i dati reali in litesvm (`svm_state_fork.rs`).
  - **Solana cerchio chiuso**: `run_fork_svm_exploit` clona **programma + stato insieme**
    ed esegue la **transazione d'attacco con invariante** offline (`svm_exploit.rs`).
    È l'equivalente completo del fork EVM: codice reale + stato reale + exploit verificato.
  - **Solana/NEAR (logica)**: `executor/cargo_runner.py` compila ed esegue il codice
    con `cargo test` (p.es. overflow silenzioso in release come su mainnet).
- **Move (Aptos/Sui)** resta allo statico: il runtime richiede la CLI Move, oggi
  non scaricabile (GitHub ristretto ai repo collegati; l'attach di repo di terzi è
  negato dalla policy; il clone in lettura dà solo git, non i binari di release).
  Via possibile: compilare la CLI dal sorgente (clone + cargo), ma è una build enorme.

### Perché l'EVM è stato "facile" e le altre no
Un solo strumento (Foundry) copre tutte le chain EVM e ne forka lo stato reale;
le famiglie non-EVM hanno linguaggi, VM e strumenti diversi, spesso ospitati su
GitHub (qui gated). Per Solana/NEAR siamo arrivati al livello di logica perché
Rust+crates.io sono disponibili; il salto al runtime completo richiede i
platform-tools/sandbox nativi.

> Injective ha **due** strati: EVM (inEVM, coperto dall'EVMAdapter) e CosmWasm (nuovo).

## Cosa serve per famiglia (motore + catalogo + strumenti)

### EVM ✅ (fatto)
- Collector: Etherscan v2 / Sourcify. Static: Slither + pattern. Dynamic: Foundry fork.
- Catalogo: le 98 classi attuali. Aggiungere una chain EVM = una voce nel registro
  + un RPC (variabile d'ambiente) + sblocco host. Nessun codice nuovo.

### TVM — Tron 🟡
- La TVM è vicina all'EVM: la **conoscenza Solidity e gran parte del catalogo valgono**.
- Ma: indirizzi **base58**, risorse **energy/bandwidth** al posto del gas, alcune
  differenze di opcode, e **Foundry non forka Tron**. Serve un adattatore con la
  toolchain Tron (TronWeb/TronBox, nodo Tron) per fetch + esecuzione.

### SVM — Solana ⬜ (motore nuovo)
- Programmi in **Rust** su Sealevel, **modello ad account** (niente storage per-contratto).
- Catalogo proprio: **missing signer check**, **missing owner check**, **account
  confusion / type cosplay**, **PDA/seeds** errati, **CPI** non verificate, overflow Rust,
  **arbitrary CPI**, mancata riconvalida degli account.
- Strumenti: **Anchor**, `cargo test`, `solana-test-validator` (fork locale), fuzzer
  **Trident**, analisi statica (clippy + regole dedicate).

### Move — Aptos / Sui ⬜ (motore nuovo)
- **Move** ha sicurezza "di nascita" (tipi *resource*, niente doppia spesa accidentale),
  quindi **meno** bug di certe classi EVM. Ma ha i suoi: **ability** errate
  (copy/drop/store/key), **object ownership** (Sui), capability mal gestite, logica.
- Strumenti: compilatore Move, **Move Prover** (verifica formale), fuzzing specifico.
- Nota: Aptos e Sui usano **due dialetti Move diversi** → due adattatori.

### Wasm — NEAR / CosmWasm ⬜ (motore nuovo)
- Contratti **Rust → Wasm**. Catalogo proprio (controlli di accesso, gestione
  cross-contract asincrona su NEAR, overflow, panics).
- Strumenti: SDK NEAR / CosmWasm, test harness Rust.

## Roadmap a fasi (dalla più economica)

1. **Fase 1 — EVM "gratis"** ✅/quasi: attivare BNB, Base, Avalanche, Arbitrum,
   Optimism, Polygon. Solo registro + RPC + sblocco host. Praticamente nessun codice.
2. **Fase 2 — Tron**: adattatore TVM (fetch via TronGrid, esecuzione via nodo Tron),
   riusando il catalogo Solidity adattato.
3. **Fase 3 — Solana**: motore SVM completo (il progetto più grande): collector,
   catalogo SVM, dynamic con Anchor/Trident. È il più richiesto dopo l'EVM.
4. **Fase 4 — Move (Aptos/Sui)**: adattatore Move + integrazione Move Prover.
5. **Fase 5 — NEAR / CosmWasm (Injective)**: adattatore Wasm.

## Come aggiungere una chain EVM oggi

1. Aggiungere una voce in `REGISTRY` (`src/baaf/chains.py`) con `family=EVM`,
   `chain_id`, `rpc_env`, `supported=True`.
2. Impostare l'RPC nella variabile d'ambiente indicata.
3. Sbloccare l'host RPC nell'ambiente.
Nessuna modifica al resto della pipeline.
