"""Agente PoC: loop scrivi -> esegui -> leggi errore -> correggi (max N)."""
from __future__ import annotations

import re

from ..config import CONFIG
from ..executor import FoundryWorkspace
from ..models import ContractSource, Hypothesis, PoCResult
from .llm import LLM

_SYSTEM = """Sei un exploit developer per smart contract in ambiente autorizzato
(audit/CTF). Scrivi test Foundry (Solidity) che DIMOSTRANO una vulnerabilità.

Regole ferree:
- Il test DEVE finire con un'asserzione di PROFITTO REALE dell'attaccante
  (es. assertGt(token.balanceOf(attacker), before)) — non assertTrue(true).
- NON falsificare il risultato: vietati vm.store sul target, vm.deal sul target
  per gonfiare il saldo, o prank che impersonano l'owner per aggirare l'access
  control invece di sfruttarlo davvero.
- Importa "forge-std/Test.sol". Il contratto target è gia in src/.
- Rispondi SOLO con il codice Solidity del file di test, dentro un unico blocco
  ```solidity ... ```. Niente spiegazioni."""

_FIRST_TEMPLATE = """Contratto target (in src/):
```solidity
{code}
```

Ipotesi di vulnerabilità da dimostrare:
- tipo: {vuln_type}
- funzione: {function}
- severità: {severity}
- razionale: {rationale}
- precondizioni: {preconditions}
- schema d'attacco: {attack_sketch}

Scrivi un file di test Foundry completo (contract {test_contract} is Test) con
una funzione `test_exploit()` che esegue l'attacco e asserisce il profitto.
Usa `setUp()` per dispiegare il target e dare fondi realistici alla vittima."""

_FIX_TEMPLATE = """Il test precedente NON ha funzionato. Output di `forge test`:
```
{output}
```

Correggi il file di test. Ricorda: deve COMPILARE, il test deve PASSARE, e deve
asserire un profitto reale dell'attaccante. Rispondi solo con il codice."""

# --- percorso B: target NON verificato, si interagisce col bytecode gia' deployato --- #
_SYSTEM_FORK = """Sei un exploit developer per smart contract in ambiente autorizzato
(audit/CTF). Scrivi test Foundry (Solidity) che DIMOSTRANO una vulnerabilità su un
contratto NON verificato, interagendo in FORK col bytecode gia' deployato.

Regole ferree:
- NON hai il sorgente: NON ridistribuire il target. Fai fork e usa l'indirizzo reale.
- In setUp(): `vm.createSelectFork(vm.envOr("FORK_URL", string("")))` NON serve —
  il fork è gia' attivo via --fork-url. Casta l'indirizzo: `target = IRecovered(TARGET)`.
- L'interfaccia `IRecovered` è gia in src/ (ricostruita dal bytecode): puoi chiamarne
  le funzioni note; per i selettori sconosciuti usa `address(TARGET).call(abi...)`.
- Il test DEVE finire con un'asserzione di PROFITTO REALE dell'attaccante
  (es. assertGt(address(attacker).balance, before) o su un token) — non assertTrue(true).
- VIETATO falsificare: niente vm.store/vm.deal sul target per gonfiare saldi, niente
  prank dell'owner per aggirare l'access control invece di sfruttarlo davvero.
- Importa "forge-std/Test.sol". Rispondi SOLO col codice Solidity in un unico blocco
  ```solidity ... ```. Niente spiegazioni."""

_FIRST_TEMPLATE_FORK = """Target NON verificato all'indirizzo {address} su {chain}.
Interfaccia ricostruita dal bytecode (in src/IRecovered.sol):
```solidity
{interface}
```
Contesto dal bytecode (funzioni note/ignote, decompilazione parziale):
```
{context}
```

Ipotesi di vulnerabilità da dimostrare:
- tipo: {vuln_type}
- funzione: {function}
- severità: {severity}
- razionale: {rationale}
- precondizioni: {preconditions}
- schema d'attacco: {attack_sketch}

Scrivi un file di test Foundry completo (contract {test_contract} is Test) con
`address constant TARGET = {address};`, `IRecovered target = IRecovered(TARGET);`
e una funzione `test_exploit()` che esegue l'attacco sul contratto FORKATO e
asserisce il profitto reale dell'attaccante."""


def _extract_solidity(text: str) -> str:
    m = re.search(r"```(?:solidity)?\s*(.*?)```", text, re.DOTALL)
    return (m.group(1) if m else text).strip()


def generate_poc(source: ContractSource, hyp: Hypothesis,
                 workspace: FoundryWorkspace, llm: LLM | None = None,
                 fork_url: str | None = None) -> PoCResult:
    """Esegue il loop agentico per una singola ipotesi."""
    llm = llm or LLM()
    test_contract = "PoC_" + re.sub(r"[^A-Za-z0-9]", "", hyp.vuln_type.title())
    test_file = f"{test_contract}.t.sol"

    fork_target = source.source_kind == "bytecode"
    if fork_target:
        system = _SYSTEM_FORK
        interface = source.files.get("IRecovered.sol", "")
        context = "\n\n".join(
            source.files[k] for k in ("RECOVERY.md", "Decompiled.txt") if k in source.files
        )
        prompt = _FIRST_TEMPLATE_FORK.format(
            address=source.address or "0x0000000000000000000000000000000000000000",
            chain=source.chain or "mainnet",
            interface=interface[:8000],
            context=context[:22000],
            vuln_type=hyp.vuln_type,
            function=hyp.function or "(n/d)",
            severity=hyp.severity.value,
            rationale=hyp.rationale,
            preconditions=", ".join(hyp.preconditions) or "(nessuna)",
            attack_sketch=hyp.attack_sketch or "(n/d)",
            test_contract=test_contract,
        )
    else:
        system = _SYSTEM
        prompt = _FIRST_TEMPLATE.format(
            code=source.merged()[:30000],
            vuln_type=hyp.vuln_type,
            function=hyp.function or "(n/d)",
            severity=hyp.severity.value,
            rationale=hyp.rationale,
            preconditions=", ".join(hyp.preconditions) or "(nessuna)",
            attack_sketch=hyp.attack_sketch or "(n/d)",
            test_contract=test_contract,
        )

    last_output = ""
    code = ""
    for attempt in range(1, CONFIG.max_poc_attempts + 1):
        reply = llm.complete(system, prompt, max_tokens=4096)
        code = _extract_solidity(reply)
        workspace.write_test(test_file, code)

        result = workspace.run(
            match_test="test_exploit",
            fork_url=fork_url,
            fork_block=CONFIG.fork_block or None,
        )
        last_output = result.output

        if result.compiled and result.passed:
            return PoCResult(
                hypothesis=hyp, confirmed=True, attempts=attempt,
                poc_code=code, forge_output=last_output,
            )
        # feedback per il prossimo giro
        prompt = _FIX_TEMPLATE.format(output=last_output[-6000:])

    return PoCResult(
        hypothesis=hyp, confirmed=False, attempts=CONFIG.max_poc_attempts,
        poc_code=code, forge_output=last_output,
        reject_reason="il PoC non compila o non passa entro i tentativi massimi",
    )
