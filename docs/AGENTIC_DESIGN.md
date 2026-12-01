# Design agentico: stato attuale e roadmap

Questo documento mappa gli elementi fondamentali di un framework agentico serio
per l'audit di smart contract sulla realtà di questo progetto: cosa è già
implementato (✅), cosa è parziale (🟡) e cosa è roadmap (⬜). L'obiettivo è essere
onesti su dove siamo — uno scaffold didattico — e chiari su dove andare.

I framework di riferimento convergono tutti su: **agenti specializzati + tool
deterministici + feedback di esecuzione reale + knowledge base evolutiva**.

## 1. Architettura multi-agente specializzata

| Ruolo | Stato | Dove |
|-------|-------|------|
| Orchestrator / Planner | ✅ (deterministico, rule-based) | `agents/planner.py` |
| Static Analysis Agent | ✅ | `static/` (Slither + pattern) |
| Dynamic / Execution Agent | 🟡 (loop PoC Foundry) | `agents/poc.py`, `executor/` |
| Fuzzing / Invariant Agent | ✅ (invariant testing + parser) | `agents/fuzzer.py` |
| Symbolic / Formal Agent | ⬜ (Mythril/Halmos) | roadmap |
| Reasoning / Correlation Agent | 🟡 (triage LLM) | `agents/triage.py` |
| Repair / Patch Agent | ⬜ | roadmap |
| Reporter / Validator Agent | ✅ (verifica + report) | `verifier/`, `cli.py` |

Prossimo passo: memoria condivisa tra agenti (vedi §5) e un planner LLM-assistito
che adatti il piano alla complessità del contratto, non solo ai detector.

## 2. Analisi statica

| Capacità | Stato |
|----------|-------|
| Pattern matching vulnerabilità note (98 classi) | ✅ `knowledge/catalog.json` |
| Integrazione Slither | ✅ `static/slither_runner.py` |
| Detector a pattern regex offline | ✅ `static/patterns.py` |
| CFG / data-flow / taint analysis | ⬜ (via Slither printers) |
| Analisi bytecode + decompilazione (no source) | ⬜ |
| Aderyn / Solhint / Semgrep | ⬜ |
| Gas analysis / anti-pattern | 🟡 (alcune voci a catalogo) |
| Multi-linguaggio (Vyper, Move, Cairo, Rust) | ⬜ (Solidity-first) |

## 3. Analisi dinamica

| Capacità | Stato |
|----------|-------|
| Generazione + esecuzione PoC (Foundry) | ✅ `executor/foundry.py` |
| Loop scrivi→esegui→correggi | ✅ `agents/poc.py` |
| Fork testing mainnet/stati storici | 🟡 (supporto `--fork-url`) |
| Property-based fuzzing / invariant testing (forge) | ✅ `agents/fuzzer.py` + `examples/invariant/` |
| Symbolic/concolic (Mythril/Manticore/Halmos) | ⬜ |
| Generazione di invarianti/proprietà | ⬜ |
| Validazione economica (profittabilità) | ✅ (invariante di profitto nel verifier) |
| Tracing storage/eventi/call stack | 🟡 (output `forge -vvvv`) |

## 4. Interazione con la blockchain

| Capacità | Stato |
|----------|-------|
| RPC / archive node | 🟡 (`config.rpc_url`, fork) |
| Sorgente verificato (Etherscan/Sourcify) | ✅ `collector/` |
| Lettura storage/bytecode/eventi | ⬜ (via `cast`, roadmap) |
| Multi-chain (EVM + L2) | 🟡 (mainnet/sepolia; estendibile) |
| Proxy/upgrade/diamond/bridge awareness | 🟡 (a catalogo, non ancora runtime) |
| DeFi primitives (AMM, lending, oracoli, MEV) | 🟡 (a catalogo) |

## 5. Knowledge base e memoria

| Capacità | Stato |
|----------|-------|
| Catalogo vulnerabilità + pattern | ✅ `knowledge/catalog.json` (98) |
| RAG su report/post-mortem (DeFiHackLabs, Solodit) | ⬜ |
| Artifact-centric memory (findings, ipotesi confutate) | ⬜ |
| Memoria di sessione / tra sessioni | ⬜ |

## 6. Ciclo di vita agentico (Plan → Execute → Observe → Refine)

| Capacità | Stato |
|----------|-------|
| Piano di audit generato (non fisso) | ✅ `planner.py` (rule-based) |
| Feedback loop (un tool influenza i successivi) | ✅ (static→plan→triage→PoC→fuzz→report) |
| Report generator unificato | ✅ `reporter.py` (Markdown + JSON) |
| Budget / stopping criteria (fuzz runs/depth, PoC attempts) | ✅ `config.py` |
| Replay-certified reporting | ✅ (finding solo se il PoC passa + invariante) |
| Parallelismo controllato | ⬜ |
| Gestione budget (tempo/gas/token) | 🟡 (`BAAF_MAX_POC_ATTEMPTS`) |

## 7. Output e usabilità

| Capacità | Stato |
|----------|-------|
| Report strutturati (JSON) | ✅ `cli.py` |
| PoC eseguibili | ✅ `examples/poc/`, output `reports/*.t.sol` |
| Remediation suggerite | ✅ (campo `remediation` a catalogo) |
| Patch validate | ⬜ (Repair Agent) |
| Explainability | 🟡 (rationale del piano + razionale ipotesi) |
| Integrazione CI/CD, MCP | ⬜ |

## 8. Aspetti trasversali

| Capacità | Stato |
|----------|-------|
| Riduzione falsi positivi (consensus + validazione dinamica) | ✅ (verifier è il cancello) |
| Contratti non verificati / bytecode-only | ⬜ |
| Sicurezza del framework (sandboxing, no fondi reali) | 🟡 (workspace effimero, fork; no chiavi) |
| Estendibilità (nuovi tool/chain/detector) | ✅ (catalogo JSON + moduli isolati) |
| Valutazione su benchmark (SmartBugs, DeFiHackLabs, CyberChainBench) | ⬜ |

## Roadmap prioritaria

1. **Symbolic/fuzzing agent**: integrare Halmos/Echidna come terza fonte, con
   consensus multi-tool prima del PoC.
2. **Memoria condivisa + RAG** su exploit storici (DeFiHackLabs) per guidare triage e PoC.
3. **Planner LLM-assistito** che adatti il piano alla complessità e ai pattern DeFi.
4. **Repair Agent** che proponga patch e le validi rieseguendo il PoC (deve fallire).
5. **Benchmark harness** (SmartBugs/DeFiHackLabs) per misurare recall e falsi positivi.
6. **Bytecode mode** per contratti non verificati (decompilazione + detector su IR).

Il principio resta invariato a ogni livello: **l'LLM propone, la macchina dispone.**
