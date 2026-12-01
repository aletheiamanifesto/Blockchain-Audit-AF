# Progetti e strumenti esistenti (panorama)

Ricerca svolta a dicembre 2026. Questo spazio è giovane e in rapido movimento:
nessuno di questi progetti agentici è stato validato in modo indipendente per la
scoperta di bug *nuovi*. I paper di ricerca sono la guida più affidabile sulle
capacità reali. Verificare sempre licenza, manutenzione e numero di star prima
di dipendere da uno di questi.

## A. Progetti agentici LLM + PoC (i più affini a questo framework)

| Progetto | Cosa fa | Spunto per noi |
|----------|---------|----------------|
| **PoCo** (ASSERT-KTH) | Framework agentico accademico: prende contratto + annotazione della vulnerabilità scritta dall'auditor e produce PoC eseguibili. Valutato su 23 vulnerabilità reali. | Il modello "annotazione umana → PoC automatico" è il più solido. Artefatti pubblici. |
| **ReX / "Prompt to Pwn"** | Studio su LLM di frontiera che generano script di exploit Foundry. | Conclusione chiave: i modelli reggono su vulnerabilità **single-contract**, falliscono sul **cross-contract**. Dataset AEG-PoC. |
| **SmartContractGuardian** | Static analysis + agenti LLM locali. Un agente "Skeptic" ricontrolla i finding, un "Exploiter" abbozza il piano, poi genera il PoC Foundry. Gira su modello locale (qwen2.5-coder:7b). | Il pattern "Skeptic agent" per tagliare i falsi positivi. |
| **SmartGuard** | Pipeline multi-agente (ExploiterAgent + GeneratorAgent). Supporta OpenAI/Anthropic. | Separazione piano/generazione, multi-provider. |
| **Aether** | Framework TUI per audit + PoC. I test Foundry generati compilano ed eseguono; knowledge base di 50+ pattern di exploit. | Knowledge base dei pattern + verifica di compilazione reale. |
| **AuditAgent** | Triage di un repo Solidity + prova con PoC Foundry. README onesto sui limiti; un PoC fallito è "non confermato", non "passato". | Esattamente la nostra filosofia: fail = non confermato. |

> Link (verificare sempre lo stato): cerca su GitHub `ASSERT-KTH/PoCo-public`,
> `advaitbd/smartguard`, `l33tdawg/aether`, `nagn4g/audit-agent`,
> `sayeedur007-design/SmartContractGuardian`, `Crimson798/AEG-PoC`.

## B. Strumenti deterministici da integrare (non reinventare)

### Esecuzione / fork testing (il motore)
- **Foundry** (`forge`, `cast`, `anvil --fork-url`) — standard de facto. È il nostro executor.

### Analisi statica & simbolica (il pre-filtro)
- **Slither** (Trail of Bits) — pattern detection veloce, API Python. **Lo integriamo.**
- **Mythril** — esecuzione simbolica.
- **Halmos** (a16z) — symbolic testing in stile Foundry.
- **Medusa** / **Echidna** (Trail of Bits) — fuzzing basato su proprietà/invarianti.
- **SMTChecker** — verifica integrata nel compilatore solc.

### Verifica formale
- **Certora Prover** — verifica formale, sempre più mainstream.

### Dati on-chain (il collector)
- **Etherscan API** / **Sourcify** — sorgente verificato.
- **web3.py** / **ethers.js** — stato on-chain.
- **Foundry `cast`** — lettura rapida di storage/stato.

## C. Consenso del settore (2026)

- L'approccio vincente è **a strati**: statico + fuzzing + simbolico + formale,
  non un singolo strumento.
- **Foundry** è spesso il centro del workflow di sicurezza perché permette di
  testare le assunzioni reali del protocollo direttamente in Solidity.
- L'**AI** è un trend in crescita per analisi del codice e rilevamento rischi,
  ma affianca, non sostituisce, gli strumenti deterministici e l'auditor umano.
- La **verifica formale** (Certora) sta diventando mainstream.
- Contesto minacce: la OWASP Smart Contract Top 10 2026 ha aggiunto la categoria
  proxy/upgradeability; perdite DeFi oltre 109M$ nel solo Q1 2026.

## Come ci posizioniamo

Questo framework **non compete** con Slither/Foundry: li **orchestra**. Il valore
aggiunto è il ciclo agentico di triage + generazione PoC con verifica oggettiva,
nello stesso spirito di PoCo e AuditAgent ma come scaffold didattico e
ispezionabile, da estendere un tipo di vulnerabilità alla volta.

---

### Fonti

- PoCo (paper + artefatti): arxiv.org/html/2511.02780v3 · github.com/ASSERT-KTH/PoCo-public
- "Prompt to Pwn" / ReX: arxiv.org/html/2508.01371v3
- SmartContractGuardian, SmartGuard, Aether, AuditAgent: vedi tabella A
- Roundup strumenti 2026: analyticsinsight.net, hacken.io, chainstack.com, dev.to
