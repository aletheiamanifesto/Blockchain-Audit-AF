# Blockchain Audit AF

**Agentic Framework** per l'audit di smart contract: raccoglie codice on-chain,
lo analizza con strumenti statici, genera ipotesi di vulnerabilità con un LLM e
prova a **confermarle automaticamente** producendo un Proof-of-Concept eseguibile
con Foundry.

> ⚠️ **Uso autorizzato soltanto.** Questo strumento è per audit su contratti di
> cui hai il permesso di fare security testing, bug bounty con scope esplicito,
> CTF (Ethernaut, Damn Vulnerable DeFi) e ricerca. Non usarlo per attaccare
> sistemi di terzi. Vedi [`docs/ETHICS.md`](docs/ETHICS.md).

---

## L'idea in una riga

> L'LLM **genera ipotesi**, gli strumenti deterministici le **confermano**.

Nessun finding viene riportato se un test Foundry non dimostra, con un'invariante
oggettiva (es. "il saldo dell'attaccante è aumentato"), che la vulnerabilità è
reale. Questo elimina la maggior parte dei falsi positivi tipici degli LLM.

## Pipeline

```
 1. COLLECTOR   → scarica sorgente verificato (Etherscan/Sourcify) + stato (RPC)
 2. STATIC      → Slither + detector a pattern riducono il rumore
 3. TRIAGE      → agente LLM guidato dalla knowledge base (51 vulnerabilità)
 4. POC LOOP    → agente LLM scrive un test Foundry → esegue → legge l'errore →
                  corregge → ripete (max N tentativi)
 5. VERIFIER    → il test passa E l'invariante di profitto è rotta? sì = finding
 6. REPORT      → solo i confermati, con PoC riproducibile
```

I passi 1, 2, 4(exec), 5 sono **deterministici**. Solo 3 e 4(scrittura) usano l'LLM.

## Installazione

```bash
# 1. Foundry (il motore di esecuzione)
curl -L https://foundry.paradigm.xyz | bash && foundryup

# 2. Il framework
git clone <questo-repo> && cd blockchain-audit-af
python -m venv .venv && source .venv/bin/activate
pip install -e .

# 3. Slither (analisi statica)
pip install slither-analyzer

# 4. Configurazione
cp .env.example .env   # inserisci ANTHROPIC_API_KEY, ETHERSCAN_API_KEY, RPC_URL
```

## Uso

```bash
# Analizza un contratto verificato on-chain
baaf analyze 0xBEeF... --chain mainnet

# Analizza un file Solidity locale (es. un esercizio)
baaf scan examples/vulnerable/Bank.sol

# Solo analisi statica, senza LLM né PoC
baaf scan examples/vulnerable/Bank.sol --static-only
```

## Copertura delle vulnerabilità

La knowledge base ([`src/baaf/knowledge/catalog.json`](src/baaf/knowledge/catalog.json))
copre **51 classi di vulnerabilità**, divise in:

- **🔍 Statiche (27)** — rilevabili leggendo il codice: reentrancy, access control,
  delegatecall/storage collision, firme (replay, malleabilità, ecrecover zero),
  overflow/cast, encode-packed, selfdestruct esposto, proxy/upgrade, ecc.
- **⚡ Dinamiche (20)** — richiedono esecuzione/stato/economia: manipolazione oracolo,
  flash loan, MEV/sandwich, slippage, ERC4626 inflation, fee-on-transfer,
  governance con flash loan, gas griefing, ecc.
- **⛓️ Blockchain (4)** — infrastruttura: verifica messaggi bridge, replay cross-chain,
  downtime sequencer L2, reorg/finalità.

Elenco completo leggibile: [`docs/VULNERABILITIES.md`](docs/VULNERABILITIES.md)
(rigenerabile con `python scripts/gen_vuln_doc.py`). Il catalogo guida sia i
detector statici che l'agente di triage LLM.

## Stato del progetto

MVP / scaffold didattico. I moduli deterministici (collector, static con Slither +
pattern regex, executor, verifier) sono funzionanti e testati; gli agenti LLM sono
implementati ma vanno affinati per tipo di vulnerabilità. **Non trova 0-day in
codice già auditato di produzione** — serve a imparare il ciclo e ad automatizzare
il lavoro ripetitivo.

Vedi [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) per i dettagli e
[`docs/EXISTING_TOOLS.md`](docs/EXISTING_TOOLS.md) per i progetti affini da cui
prendere spunto o integrare.

## Licenza

MIT. Vedi [`LICENSE`](LICENSE).
