# Architettura

## Principio guida

> **L'LLM propone, la macchina dispone.**

Ogni finding deve superare un cancello deterministico: un test Foundry che rompe
un'invariante oggettiva. Senza quella prova, l'ipotesi dell'LLM viene scartata.
Questo tiene il tasso di falsi positivi basso, che è il problema numero uno degli
auditor automatici basati su LLM.

## Flusso dei dati

```
address/file
     │
     ▼
┌──────────────┐   sorgente + stato
│ 1. Collector │──────────────────────┐
└──────────────┘                       │
     │ .sol                            │
     ▼                                 │
┌──────────────┐  hint (JSON)          │
│ 2. Static    │  Slither              │
└──────────────┘                       │
     │                                 │
     ▼                                 ▼
┌───────────────────────────────────────────┐
│ 3. Triage Agent (LLM)                       │
│    input: sorgente + hint statici           │
│    output: Hypothesis[] (JSON strutturato)  │
└───────────────────────────────────────────┘
     │  per ogni ipotesi
     ▼
┌───────────────────────────────────────────┐
│ 4. PoC Agent (LLM, loop)                    │
│    ┌─────────────────────────────────┐     │
│    │ scrivi test Foundry da template │     │
│    │        │                         │     │
│    │        ▼                         │     │
│    │  forge test  ◄── Executor        │     │
│    │        │                         │     │
│    │   passa? ──no──► leggi stderr ──┐│     │
│    │        │                        ││     │
│    │       sì                        ││     │
│    │        │        riscrivi  ◄─────┘│     │
│    └────────┼─────────────────────────┘     │
└─────────────┼───────────────────────────────┘
              ▼
┌───────────────────────────────────────────┐
│ 5. Verifier (deterministico)                │
│    - il test è PASSED?                       │
│    - l'invariante di profitto è asserita?    │
│    - nessun cheatcode "barato" (vm.store..)? │
└───────────────────────────────────────────┘
              │  confermati
              ▼
      6. Report (JSON + Markdown)
```

## Moduli

| Modulo | File | Deterministico? |
|--------|------|-----------------|
| Collector | `src/baaf/collector/` | ✅ |
| Static | `src/baaf/static/slither_runner.py` | ✅ |
| LLM client | `src/baaf/agents/llm.py` | — |
| Triage agent | `src/baaf/agents/triage.py` | ❌ (LLM) |
| PoC agent | `src/baaf/agents/poc.py` | ❌ (LLM) + ✅ (exec) |
| Executor | `src/baaf/executor/foundry.py` | ✅ |
| Verifier | `src/baaf/verifier/invariant.py` | ✅ |
| Orchestratore | `src/baaf/pipeline.py` | mix |

## Il cancello di verifica (anti-falsi-positivi)

Il verifier NON si fida del fatto che il test "passi". Controlla anche che:

1. Il test contenga un'asserzione di **profitto reale** (`assertGt(balanceAfter,
   balanceBefore)` o equivalente sul token target), non un banale `assertTrue(true)`.
2. Non vengano usati cheatcode che **falsificano** il risultato: `vm.store`,
   `vm.deal` sul target, `vm.prank` del contratto stesso in modo da aggirare
   l'access control invece di sfruttarlo. (lista in `verifier/invariant.py`)
3. Il PoC parta dallo **stato reale** (fork) o da un `setUp` che riproduce il
   contesto, non da uno stato costruito ad arte per far vincere l'attaccante.

Questi controlli sono euristici e vanno rafforzati: sono il punto in cui un
auditor automatico ingenuo si inganna da solo.

## Estendere il framework

Aggiungere un nuovo tipo di vulnerabilità = aggiungere:
1. Un pattern/hint in `static/` (o lasciarlo scoprire a Slither).
2. Una voce nella knowledge base del prompt di triage (`agents/triage.py`).
3. Un template PoC specifico in `templates/` se quello generico non basta.

Consiglio: partire da UN tipo (reentrancy single-contract), farlo funzionare
end-to-end, poi allargare. Il cross-contract è la frontiera difficile.

## Limiti noti

- La **logica di business** (incentivi, invarianti economiche) sfugge all'LLM se
  non la si modella esplicitamente.
- Gli exploit **cross-protocollo** (flash loan + oracolo + vault) sono difficili
  da generare automaticamente.
- **Costo**: il loop esegue `forge test` molte volte; su migliaia di contratti
  il costo in compute e token è reale. Prevedere caching e rate limiting.
