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
  amm_pair / lending_ctoken / router / bridge` + capability (`upgradeable/ownable/
  access_control/mintable`). È il **routing** per i detector mirati.
- Agganciato ai finding: `contract.category` + `contract.category_tags`.
- **Bridge** riconosciuto per selettori keccak-verificati delle famiglie canoniche
  (OP Stack / Arbitrum / Polygon PoS / CCTP-AMB) con soglia `strong_k=2` (ABI disgiunte
  tra famiglie). Verificato live: OP Stack L1StandardBridge → `classe=bridge` → genera
  `INV-BRIDGE-MINT-BACKED` (critical). FP=0 sui 16 blue-chip del corpus (il bridge reale
  incluso resta sotto soglia). Limite: proxy custom non risolti dalle slot standard
  (Polygon RootChainManager) → impl irraggiungibile → resta `unknown`.
- **Governance +1 hop**: quando l'admin è un ProxyAdmin (contratto con `owner()`), risale
  al proprietario effettivo (Safe/timelock). OP L1StandardBridge: admin=ProxyAdmin →
  owner = Safe 2-of-2 → rischio **HIGH** (prima MEDIUM).

### Regole access-control (fast path)
R01 init non protetto · R03 delegatecall · R04 selfdestruct · R05 tx.origin ·
R06 upgrade non protetto · R08 selfdestruct non protetto · R10 mint non protetto ·
**R11** donation/inflation · **R12** burn non protetto · **R13** oracle spot
manipolabile · **R14** callback/reentrancy double-mint.
Seguono proxy→implementazione (EIP-1967/1822/1167) e delega EIP-7702. Il bytecode
viene ripulito dal trailer di metadata CBOR prima del disassemblaggio.

**Declass UUPS (R06/R01) — fatto.** Misurato dal vivo su **1.264 contratti appena nati**
(Base/Ethereum/Polygon, watch real-time): **0 eligible**, ma un falso positivo *sistematico*
in testa alla coda — `R06_UNPROTECTED_UPGRADE` (×142) e `R01_UNPROTECTED_INIT` su
implementazioni **UUPS**. Causa: lo scan a range-shallow non vede `_authorizeUpgrade()` /
il modifier `initializer` perché sono funzioni interne *fattorizzate fuori* dal range del
selettore → CALLER assente dal corpo. Fix: quando il codice espone `proxiableUUID()`
(`0x52D1902D`, firma ERC-1822 esposta solo da un'impl UUPS standard) R06/R01 vengono
**declassate** (severity MEDIUM, confidence 0.40, `evidence.declassed=True`) e **non impongono
più il pavimento `ALWAYS_ALERT`** (`score.bucket_for`): scorrono per valore come gli altri.
Non si sopprime il finding (il recall su un vero UUPS aperto resta, confermabile al deep
stage con la sonda `eth_call` da mittente casuale). Verificato: i due positivi del corpus
(`pos_unprotected_upgrade` 93.7, `pos_unprotected_init` 88.0) **non** espongono proxiableUUID
→ restano critical/eligible (recall takeover invariato 3/4, **FP=0/1000**); gli impl UUPS reali
che davano alert 88.54/60.91 ora escono **noise** (19.0/15.5). Limite onesto: l'account
ERC-6551 (`initialize()` aperto *by design*, controllo via proprietà dell'NFT) non espone
proxiableUUID → resta demandato allo stage source (che lo identifica come `AccountProxy`).

### Detector 2c — Donation/inflation (R11) — fatto (bytecode-only)
- Scatta quando il **prezzo delle share è derivato dal saldo on-chain**
  (`balanceOf(address(this))`/`SELFBALANCE`) **raggiungibile dal corpo** di una
  funzione di tasso/conversione — reachability bounded sui salti interni.
- Verificato live: **scatta** su MetaMorpho steakUSDC/gtUSDC (`totalAssets()` legge
  il saldo); **muto** su sDAI/sFRAX (tasso dal pot DSR, fonte esterna → niente FP).
- È un **segnale di routing** MEDIUM/0.50, non un verdetto: la mitigazione
  (virtual-offset/dead-shares OZ v5) è quasi invisibile nel bytecode → `effective_risk`
  resta `eligible=False` finché lo stage deep (source/fork) non la esclude.
- **Limite noto**: la derivazione *cross-function* dei cToken (Compound/Venus: saldo
  letto in `getCashPrior()` via jump-table calcolata) non è ricostruibile col
  jump-following statico → demandata a source/CFG. Si evita così anche il rumore di
  flaggare in blocco ogni fork di Compound.
- Fix collaterale: collisione di firma `skim(address)` (marker strong di `amm_pair`)
  non dirotta più la classe di un vault con coverage piena.

### Backtest su corpus reale — fatto
`scout/backtest.py` + `scout backtest` + `tests/fixtures/corpus_real/` (manifest +
`.hex` committati, replay offline/deterministico). Negativi = bytecode mainnet di
15 blue-chip verificati; positivi = riproduzioni compilate (solc) con overlay
fork-confermato. Rigenerazione: `scratchpad/build_corpus.py`.

Risultati misurati (config `effective_risk.2026.12.1`):
- **FP = 0 / 1000** a ogni soglia sui 15 blue-chip — **anche dove le regole sparano**:
  AAVE→R06(critical, score 39.9), steakUSDC/gtUSDC→R11(21.0), WBTC/USDC→R05(14.7),
  WETH/LINK/cDAI→R03(18.9). Il gate+score tiene tutti sotto la soglia di alert e
  `eligible=False`: è la prova che il sistema è preciso anche con regole rumorose.
- **Recall takeover@75 = 0.67 (2/3)**: R01 (88.0) e R06 (93.7) confermati-eligible;
  R10 su mint compilato = MISS.
- lowsev (selfdestruct) e watch (R11 donation) restano sotto soglia **by design**.

Limite di recall **misurato** (non congetturato): le regole access-control usano il
range shallow del selettore; quando il compilatore fattorizza la logica (SSTORE/CALLER)
fuori da quel range via jump-table calcolata, la regola **manca** (R10 su
`mint(address,uint256)`, R08 degrada a R04). Non si allarga alla closure in fretta:
il jump-following statico non segue i jump calcolati → rischio di mancare i check
CALLER fattorizzati e produrre FP "non protetto". Fix corretto: CFG/source (sotto).
Non è stato toccato il core delle regole.

## Roadmap — Fase 2 (detector mirati)

Prerequisito trasversale: **source ingestion** — **primo slice fatto**
(`scout/ingest/source.py` + `scout source`, via Sourcify v2, aperto/multi-chain).
Fornisce: verifica del source, **risoluzione proxy custom** (il `MaticProxy` di Polygon
RootChainManager, che le slot EIP-1967/legacy NON intercettano, risolto all'impl
`0xF023…`), **selettori dall'ABI** verificato (niente falsi da jump-table/metadata) e
**storage layout** (variabile→slot). Verificato live end-to-end: proxy custom → impl →
`classe=bridge` → `INV-BRIDGE-MINT-BACKED`. Resta da fare: usare lo storage-layout per i
detector cross-function (cToken di R11, burn fattorizzato di R12) e la conferma delle
mitigazioni, e agganciare l'ingestion al pipeline (ora è on-demand: modulo + CLI).

**Matcher source-grade** (`scout/enrich/source_rules.py` + `scout source --rules`): chiudono
i buchi di recall del CFG shallow-range usando il source verificato. **S-R11** (cToken
donation cross-function: `getCash*` legge `balanceOf(address(this))` + `exchangeRateStored`)
— verificato live su Compound CErc20Delegate → scatta su `getCashPrior` e fa da ponte a
`INV-CTOKEN-RATE-MONOTONE`. **S-R10/S-R12** (mint/burn esternamente richiamabili che
cambiano la supply senza guardia). Conservativi (in dubbio non scattano: DAI, con `mint`
`auth`-guardato, resta muto → niente FP). Source-grade (confidence > del bytecode WATCH)
ma pur sempre segnali di routing: il verdetto resta al deep stage su fork.
**S-R15** (router/executor a call arbitrarie): `<t>.call{...}(<data>)` con target E calldata
controllati dal chiamante (parametro, o campo calldata `.target` stile Call3) → superficie da
drain di approvazioni/fondi residui. Esclude gli helper tipo OZ `Address.sendValue` (dati
vuoti) e i target fissi (variabili di stato). Verificato live su Relay `RelayRouter` → scatta
e fa da ponte a `INV-ROUTER-NO-STANDING-FUNDS` / `INV-ROUTER-TARGET-ALLOWLISTED`; muto su
DAI/WETH/UniV2/OP-bridge/cToken. Il rilevamento a bytecode è volutamente NON spedito: empirico
sui 16 blue-chip, `CALL`+`CALLDATACOPY` manca il vero multicall (fattorizzato, muro CFG) e
spara su 6/16 → solo source-grade + classe `router`.
**S-R16** (allowance sweeper — *allowance sniping lato audit*): una funzione external/public
NON protetta chiama `transferFrom`/`safeTransferFrom` con `from` = parametro arbitrario del
chiamante → chiunque può spostare i token di **qualunque vittima che ha dato l'approvazione al
contratto** (spender drenabile). È il lato *detection* dell'allowance sniping: il tool rileva e
classifica la superficie, NON drena. Asimmetria onesta come per il burn: `transferFrom(msg.sender,…)`
tira i *propri* token (sicuro, router normale), `transferFrom(address(this),…)` muove i fondi del
*contratto* (non di una vittima) → entrambi muti; scatta solo su `from` controllato dal chiamante.
Conservativo: salta se la funzione è protetta (modificatore/ruolo/`_spendAllowance`) **o** se valida
il `from` via **firma** (`ecrecover`/`permit*`/`SignatureChecker`/`isValidSignature`) → niente FP su
Permit2/EIP-2612. `severity=high`, `confidence=0.6`; fa da ponte a `INV-ROUTER-NO-STANDING-FUNDS`
(fork: lascia un'approvazione residua e prova a drenarla → deve fallire). Il front-running di `approve`
in mempool resta **fuori ambito** (è esecuzione offensiva, non audit); qui si chiude il buco a monte:
lo *spender* che rende quell'approvazione sfruttabile.

| # | detector | classe bersaglio | stato |
|---|----------|------------------|-------|
| 2c | Donation & supply-cap (inflation) | ERC4626 / lending (Venus-style) | **fatto** (R11 bytecode + **S-R11 source-grade** per il cToken cross-fn: `getCash*`→`balanceOf(this)`) |
| 2b | Burn/transfer accounting | AMM pair / token deflazionistico (BCE-style) | **fatto** (R12 bytecode + **S-R10/S-R12 source-grade** per il mint/burn fattorizzato non protetto) |
| oracle | Prezzo spot manipolabile (flash-loan) | consumer di prezzo (lending/vault) | **fatto** (R13 WATCH: getReserves/getAmountsOut senza TWAP/feed) |
| gov | Governance-topology (admin key = TVL) | tutte (proxy/ownable) | **fatto** (`scout/enrich/governance.py` + `scout governance`) |
| 2e | Invariant generator (template per classe) | vault/AMM/lending/stable/erc20 | **fatto** (`scout/fastpath/invariants.py` + `scout invariants`; ponte regola→invariante→PoC) |
| 2a | Reentrancy/callback double-mint | vault/NFT con callback (SolV-style) | **fatto** (R14 WATCH: callback al destinatario in conio/claim senza guard; booster CEI) |
| 2d | Privilege analyzer (ruoli/timelock/multisig) | tutte | **fatto in gran parte** (R06/R10/R12/R08 + governance-topology) |
| router | Call esterna arbitraria (approval/funds drain) | router/multicall-executor | **fatto** (classe `router` + **S-R15 source-grade**; invarianti NO-STANDING-FUNDS / TARGET-ALLOWLISTED; bytecode non affidabile → non spedito) |
| allowance | Allowance sweeper (allowance sniping, lato audit) | spender/router con `transferFrom` | **fatto** (**S-R16 source-grade**: `transferFrom(from arbitrario,…)` senza guardia né firma → ponte a `INV-ROUTER-NO-STANDING-FUNDS`; front-running `approve` in mempool = fuori ambito, esecuzione offensiva) |
| allowance | Esposizione da allowance (lato vittima, quantificazione) | owner che hanno approvato uno spender drenabile | **fatto** (`scout/enrich/allowance.py` + `scout allowance`: scopre dai log `Approval`/`ApprovalForAll`/Permit2, **rilegge fresche** le `allowance()`, scarta scadute/revocate/honeypot, incrocia con R15/R16 → rischio + report. Read-only, non drena) |

### Esposizione da allowance — lato vittima (quantificazione, non esecuzione)
`scout/enrich/allowance.py` + `scout allowance <spender>`: dato uno spender che un detector
ha già segnalato drenabile (R15/R16), risponde a *CHI è esposto* — quanti owner hanno
un'approvazione **viva** verso quello spender — per mettere la superficie reale di un
allowance-sniping nel report. **Read-only**: legge log e fa `eth_call allowance(...)`; non
costruisce né firma transazioni. Trappole gestite esplicitamente (in ordine di frequenza):
il log serve **solo** a scoprire le coppie (owner, token), il valore vivo viene **sempre** da
una rilettura fresca di `allowance()` → copre allowance **parziale**, **revoca** `approve(0)`,
**già consumata**; l'**honeypot** (Approval falso) cade perché la verifica reverte → `unverifiable`,
non contata; **Permit2** (`0x0000…78BA3`, evento e `allowance(owner,token,spender)` con
**scadenza** uint48) → le scadute scartate; **blacklist/pausa** (USDT/USDC), **fee-on-transfer**,
**rebasing**, **proxy upgradeable** → non assunti in silenzio, sono **caveat** del report;
**getLogs** inaffidabile (BSC public node) → range **suddiviso ricorsivamente**, i buchi non
recuperati segnati (`gaps`, `scanned_ok=False`, conteggio = floor). `coverage_note`: i grant
**EIP-2612 permit** senza evento `Approval` e le approvazioni **ERC721 a singolo tokenId** non
sono scopribili dai log → assenza ≠ sicurezza. Verificato live end-to-end (Ethereum, finestra
120 blocchi, spender=Permit2): 103 owner con allowance viva, 87 illimitate, 0 non verificabili.

### Motore dinamico (onesto)
Non sintesi generale di exploit: **harness templati per pattern**, istanziati sul
target e verificati su **fork anvil** — `flashloan→donation→borrow`,
`NFT callback→double mint`, `burn+sync`. Primo filtro già disponibile: sonda
`eth_call` da mittente arbitrario per confermare/smentire un'autorizzazione mancante.

### Fuori ambito (motori/domini separati)
Cosmos/IBC (VM diversa), circuiti ZK, compromissione di chiavi/opsec.
