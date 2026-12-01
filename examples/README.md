# Esempi

Due cartelle, due scopi:

- **`vulnerable/`** — contratti **deliberatamente vulnerabili**, uno per classe.
  Sono l'input per lo scanner del framework (`baaf scan examples/vulnerable/X.sol`).
- **`poc/`** — **Proof-of-Concept di riferimento** scritti a mano: il risultato
  che l'agente dovrebbe saper generare da solo. Ognuno è un test Foundry che
  *dimostra* l'exploit con un'invariante di profitto/impatto.

> ⚠️ Solo a scopo didattico e per test in locale. Vedi [`../docs/ETHICS.md`](../docs/ETHICS.md).

## Mappa esempio → vulnerabilità → PoC

| Contratto vulnerabile | Classe | PoC di riferimento |
|-----------------------|--------|--------------------|
| `vulnerable/Bank.sol` | reentrancy | `poc/Reentrancy_PoC.t.sol` |
| `vulnerable/UnprotectedVault.sol` | access control | `poc/AccessControl_PoC.t.sol` |
| `vulnerable/DelegateProxy.sol` | delegatecall arbitrario + collisione storage | `poc/DelegatecallCollision_PoC.t.sol` |
| `vulnerable/InflationVault.sol` | ERC4626 inflation (primo depositante) | `poc/ERC4626Inflation_PoC.t.sol` |
| `vulnerable/SignatureClaim.sol` | signature replay | `poc/SignatureReplay_PoC.t.sol` |
| `vulnerable/KingOfEther.sol` | DoS con revert su push-payment | `poc/DosKing_PoC.t.sol` |
| `vulnerable/SpotOracleLending.sol` | manipolazione oracolo spot | `poc/OracleManipulation_PoC.t.sol` |

## Come eseguire i PoC

I PoC sono test Foundry autoconsistenti (importano solo il contratto vulnerabile
e `forge-std`). Da un progetto Foundry con `forge-std` installato:

```bash
# tutti i PoC
forge test --match-path "examples/poc/*" -vvv

# uno solo
forge test --match-path "examples/poc/ERC4626Inflation_PoC.t.sol" -vvv
```

Se parti da zero:
```bash
forge init --no-git baaf-playground
cd baaf-playground
cp -r ../examples .
forge test --match-path "examples/poc/*" -vvv
```

Ogni `test_exploit()` termina con un'asserzione oggettiva (profitto dell'attaccante,
vault svuotato, o DoS dimostrato): è il "ground truth" verso cui punta l'agente.

## Invariant / fuzzing (`invariant/`)

Oltre ai PoC mirati, il framework usa il **fuzzing a invarianti**: non costruisce
un singolo exploit ma definisce una proprietà che deve sempre valere e lascia che
Foundry provi sequenze casuali di transazioni finché la rompe.

- `vulnerable/BrokenToken.sol` — token con bug di contabilità (`claimAirdrop`
  conia saldo senza aggiornare `totalSupply`).
- `invariant/BrokenToken.invariant.t.sol` — Handler + invariante
  `sum(balanceOf) == totalSupply`.

```bash
forge test --match-path "examples/invariant/BrokenToken.invariant.t.sol" -vvv
```

Il fuzzer trova e **riduce** il controesempio alla singola chiamata `claimAirdrop()`.
La libreria di invarianti generiche riusabili è in `src/baaf/agents/fuzzer.py`
(`INVARIANT_TEMPLATES`): solvenza ETH/token, integrità del supply, debito vs
collaterale, "nessun prelievo oltre il deposito", ecc.
