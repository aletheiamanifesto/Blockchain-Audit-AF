# Scout — stato e roadmap

Early-warning whitehat per contratti EVM **appena deployati**: rileva e classifica
pattern a rischio, **non esegue attacchi**. Ogni PoC va eseguito solo su fork/locale.

## Costruito (questa iterazione)

### Scraping universale real-time
- **Registro chain estendibile** (`scout/registry.py`): builtin + `config/chains.json`.
  Agganciare una chain EVM nuova non richiede modifiche al codice.
  - `scout add-chain <nome> --rpc <url>` — sonda chainId + `eth_getBlockReceipts` e salva.
- **Watcher real-time** (`scout/live.py`): segue la testa di N chain in parallelo e
  analizza solo i blocchi appena confermati, riusando il pipeline del backfill.
  - `scout watch --chains a,b,c` (o `--rpc <url>` per una chain ad-hoc).
- Chain integrate di recente: **Robinhood Chain** (4663), **Elysium/Kinetiq** (99901).

### Classificazione contratti (componente 1)
- `scout/fastpath/classify.py`: dai selettori → `erc20 / erc721 / erc4626_vault /
  amm_pair / lending_ctoken / bridge` + capability (`upgradeable/ownable/
  access_control/mintable`). È il **routing** per i detector mirati.
- Agganciato ai finding: `contract.category` + `contract.category_tags`.

### Regole access-control (fast path)
R01 init non protetto · R03 delegatecall · R04 selfdestruct · R05 tx.origin ·
R06 upgrade non protetto · R08 selfdestruct non protetto · R10 mint non protetto.
Seguono proxy→implementazione (EIP-1967/1822/1167) e delega EIP-7702.

## Roadmap — Fase 2 (detector mirati)

Prerequisito trasversale: **source ingestion** (Blockscout/Etherscan/Sourcify) +
storage-layout/ruoli. I detector 2a–2c/2e sono molto più affidabili col source.

| # | detector | classe bersaglio | stato |
|---|----------|------------------|-------|
| 2c | Donation & supply-cap (inflation) | ERC4626 / lending (Venus-style) | da fare |
| 2b | Burn/transfer accounting | AMM pair / token deflazionistico (BCE-style) | da fare |
| 2a | Reentrancy/callback double-mint | vault con callback (SolV-style) | da fare |
| 2d | Privilege analyzer (ruoli/timelock/multisig) | tutte | parziale (R06/R10/R08) |
| 2e | Invariant generator (template per classe) | vault/AMM/lending/stable | da fare |

### Motore dinamico (onesto)
Non sintesi generale di exploit: **harness templati per pattern**, istanziati sul
target e verificati su **fork anvil** — `flashloan→donation→borrow`,
`NFT callback→double mint`, `burn+sync`. Primo filtro già disponibile: sonda
`eth_call` da mittente arbitrario per confermare/smentire un'autorizzazione mancante.

### Fuori ambito (motori/domini separati)
Cosmos/IBC (VM diversa), circuiti ZK, compromissione di chiavi/opsec.
