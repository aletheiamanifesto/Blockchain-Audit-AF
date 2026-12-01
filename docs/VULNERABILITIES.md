# Catalogo delle vulnerabilità

Generato da `src/baaf/knowledge/catalog.json` via `scripts/gen_vuln_doc.py`. Non modificare a mano: modifica il JSON e rigenera.

**Totale: 98 voci.** Classi: static (codice), dynamic (runtime/economia), blockchain (infrastruttura).


## 🔍 Statiche (rilevabili leggendo il codice) (53)

### 🔴 Access control mancante su funzione privilegiata (`access-control-missing` · SWC-105)
- **Severità:** critical
- **Segnali statici:** funzione che cambia owner/preleva/mint senza modifier onlyOwner
- **Detector Slither:** suicidal, arbitrary-send-eth
- **Verifica dinamica:** chiama la funzione da un indirizzo random e verifica l'effetto privilegiato
- **Strategia PoC:** setOwner(attacker); withdrawAll()
- **Correzione:** Ownable/AccessControl di OpenZeppelin
- **Esempio:** `examples/vulnerable/UnprotectedVault.sol`

### 🔴 Initializer non protetto (proxy) (`unprotected-initializer` · SWC-118)
- **Severità:** critical
- **Segnali statici:** funzione initialize() senza modifier initializer; manca _disableInitializers nel constructor
- **Detector Slither:** unprotected-upgradeable
- **Verifica dinamica:** chiama initialize() una seconda volta o sull'implementazione
- **Strategia PoC:** initialize(attacker) -> diventi owner del proxy/implementazione (caso Parity)
- **Correzione:** modifier initializer, _disableInitializers() nel constructor dell'implementazione

### 🔴 Delegatecall con collisione di storage (`delegatecall-storage-collision` · SWC-124)
- **Severità:** critical
- **Segnali statici:** delegatecall verso implementazione con layout di storage non allineato
- **Detector Slither:** controlled-delegatecall
- **Verifica dinamica:** esegui una funzione dell'impl che scrive uno slot che nel proxy e owner/implementation
- **Strategia PoC:** setValue() sovrascrive lo slot 0 = indirizzo implementation/owner
- **Correzione:** slot EIP-1967, storage namespaced ERC-7201, __gap, OZ Upgrades
- **Esempio:** `examples/vulnerable/DelegateProxy.sol`

### 🔴 Delegatecall a destinazione arbitraria (`arbitrary-delegatecall` · SWC-112)
- **Severità:** critical
- **Segnali statici:** delegatecall(target) con target da input utente
- **Detector Slither:** controlled-delegatecall
- **Verifica dinamica:** fornisci un contratto Evil con lo stesso layout che sovrascrive owner
- **Strategia PoC:** exec(evil, abi.encodeCall(Evil.pwn,(attacker)))
- **Correzione:** mai delegatecall verso indirizzi non fidati; whitelist
- **Esempio:** `examples/vulnerable/DelegateProxy.sol`

### 🔴 selfdestruct non protetto (suicidal) (`selfdestruct-exposed` · SWC-106)
- **Severità:** critical
- **Segnali statici:** selfdestruct raggiungibile senza access control
- **Detector Slither:** suicidal
- **Verifica dinamica:** chiama la funzione che fa selfdestruct da un indirizzo random
- **Strategia PoC:** distruggi il contratto / congela fondi (caso Parity 2017)
- **Correzione:** proteggere con onlyOwner; evitare selfdestruct

### 🔴 Scrittura su storage arbitrario (`arbitrary-storage-write` · SWC-124)
- **Severità:** critical
- **Segnali statici:** indice/slot di storage controllato dall'utente in una scrittura
- **Detector Slither:** controlled-array-length
- **Verifica dinamica:** scrivi su uno slot che mappa a owner/variabili critiche
- **Strategia PoC:** manipola la lunghezza di un array per sovrascrivere slot sensibili
- **Correzione:** validare indici/slot; evitare assembly non necessario

### 🔴 Mint non autorizzato o illimitato (`infinite-mint`)
- **Severità:** critical
- **Segnali statici:** funzione mint senza access control o senza cap
- **Verifica dinamica:** chiama mint da indirizzo random / oltre il supply massimo
- **Strategia PoC:** conia token infiniti e vendili (caso Cover/Paid Network)
- **Correzione:** onlyMinter + cap; invarianti su totalSupply
- **Esempio:** `examples/vulnerable/BrokenToken.sol`

### 🔴 Implementazione UUPS non inizializzata (`uninitialized-uups-impl`)
- **Severità:** critical
- **Segnali statici:** implementazione UUPS senza _disableInitializers nel constructor
- **Detector Slither:** unprotected-upgradeable
- **Verifica dinamica:** inizializza l'implementazione, diventa admin e chiama upgradeToAndCall
- **Strategia PoC:** selfdestruct dell'implementazione -> brick del proxy (caso Parity-like)
- **Correzione:** _disableInitializers() nel constructor dell'implementazione

### 🟠 Autenticazione via tx.origin (`tx-origin-auth` · SWC-115)
- **Severità:** high
- **Segnali statici:** require(tx.origin == ...)
- **Detector Slither:** tx-origin
- **Verifica dinamica:** contratto malevolo intermedio chiamato dalla vittima che inoltra al target
- **Strategia PoC:** la vittima chiama il contratto esca, che chiama il target: tx.origin resta la vittima
- **Correzione:** usare msg.sender

### 🟠 Valore di ritorno non controllato (`unchecked-return-value` · SWC-104)
- **Severità:** high
- **Segnali statici:** token.transfer senza check; .send() ignorato; .call() con ok non letto
- **Detector Slither:** unchecked-transfer, unchecked-lowlevel, unchecked-send
- **Verifica dinamica:** usa un token che restituisce false; verifica contabilita errata
- **Strategia PoC:** transfer fallisce silenziosamente ma lo stato interno risulta accreditato
- **Correzione:** SafeERC20 (safeTransfer, forceApprove); controllare sempre ok

### 🟠 Overflow/underflow aritmetico (`integer-overflow` · SWC-101)
- **Severità:** high
- **Segnali statici:** solidity <0.8 senza SafeMath; blocco unchecked con somma/sottrazione
- **Verifica dinamica:** forza 0 - 1 su un saldo in un blocco unchecked
- **Strategia PoC:** underflow del saldo -> 2^256-1
- **Correzione:** solidity >=0.8; unchecked solo dove dimostrabilmente sicuro

### 🟠 Signature replay (manca nonce/chainid/deadline) (`signature-replay` · SWC-121)
- **Severità:** high
- **Segnali statici:** ecrecover su hash senza nonce, block.chainid, address(this), deadline
- **Verifica dinamica:** riusa la stessa firma due volte / su un'altra chain o contratto
- **Strategia PoC:** claim() con la stessa (v,r,s) ripetuto
- **Correzione:** EIP-712 con domain separator, nonces[user]++, deadline
- **Esempio:** `examples/vulnerable/SignatureClaim.sol`

### 🟠 ecrecover restituisce address(0) (`ecrecover-zero` · SWC-117)
- **Severità:** high
- **Segnali statici:** require(ecrecover(...) == signer) con signer potenzialmente 0
- **Verifica dinamica:** firma invalida -> ecrecover 0; se signer non inizializzato passa
- **Strategia PoC:** firma malformata quando signer==address(0)
- **Correzione:** ECDSA.recover di OZ (rifiuta 0 e s alto); controllare signer != 0
- **Esempio:** `examples/vulnerable/SignatureClaim.sol`

### 🟠 Puntatore storage non inizializzato (`uninitialized-storage-pointer` · SWC-109)
- **Severità:** high
- **Segnali statici:** struct in storage dichiarata ma non inizializzata (vecchie versioni)
- **Detector Slither:** uninitialized-storage
- **Verifica dinamica:** il puntatore punta allo slot 0 e sovrascrive variabili critiche
- **Strategia PoC:** manipolazione indiretta dello slot 0
- **Correzione:** solidity moderno lo vieta; inizializzare sempre

### 🟠 Modifier senza _; (bypass) (`incorrect-modifier`)
- **Severità:** high
- **Segnali statici:** modifier che su alcuni path non esegue _;
- **Detector Slither:** incorrect-modifier
- **Verifica dinamica:** percorri il ramo in cui il modifier non blocca
- **Strategia PoC:** il controllo viene saltato silenziosamente
- **Correzione:** garantire _; o revert su ogni percorso

### 🟠 Slippage non protetto (amountOutMin=0) (`slippage-zero` · SWC-114)
- **Severità:** high
- **Segnali statici:** router.swap... con minOut 0 e deadline=block.timestamp
- **Verifica dinamica:** sandwich garantito sulla tx
- **Strategia PoC:** estrazione di valore via sandwich
- **Correzione:** minOut calcolato off-chain, deadline reale

### 🟠 Rischi di upgrade/proxy (OWASP 2026) (`proxy-upgradeability`)
- **Severità:** high
- **Segnali statici:** funzione di upgrade senza timelock/multisig; layout non gestito tra versioni
- **Detector Slither:** unprotected-upgradeable
- **Verifica dinamica:** upgrade a un'implementazione malevola / collisione layout su upgrade
- **Strategia PoC:** chi controlla l'upgrade puo sostituire la logica e rubare
- **Correzione:** timelock + multisig, controllo layout (OZ Upgrades), UUPS con _authorizeUpgrade

### 🟠 EIP-2612 permit: replay / deadline assente (`permit-issues` · SWC-121)
- **Severità:** high
- **Segnali statici:** permit() senza nonce/deadline corretti o senza fallback al fallimento
- **Verifica dinamica:** riusa un permit o sfruttane il fallimento silenzioso (DoS via front-run del permit)
- **Strategia PoC:** replay del permit o griefing che annulla il permit della vittima
- **Correzione:** nonce+deadline EIP-712; try/catch sul permit

### 🟠 Clash di selector nel proxy (`function-selector-clash`)
- **Severità:** high
- **Segnali statici:** funzioni del proxy con selector che collidono con l'implementazione
- **Verifica dinamica:** una chiamata destinata all'impl viene intercettata dal proxy
- **Strategia PoC:** dirottamento di funzione per collisione a 4 byte
- **Correzione:** proxy trasparente (OZ) o Diamond con gestione selector

### 🟠 Confusione storage/memory (`storage-memory-confusion`)
- **Severità:** high
- **Segnali statici:** struct/array in memory modificata attesa in storage (o viceversa)
- **Verifica dinamica:** le modifiche non persistono o persistono inaspettatamente
- **Strategia PoC:** logica che agisce su una copia invece che sullo stato
- **Correzione:** dichiarare esplicitamente storage/memory; test

### 🟠 Jump arbitrario via function type (`arbitrary-jump` · SWC-127)
- **Severità:** high
- **Segnali statici:** assegnazione di puntatori a funzione da dati non fidati
- **Verifica dinamica:** forza un jump a un offset controllato
- **Strategia PoC:** esecuzione di codice fuori flusso
- **Correzione:** evitare function type da input; validare

### 🟡 Troncamento in cast esplicito (`integer-cast-truncation` · SWC-101)
- **Severità:** medium
- **Segnali statici:** uint128(x) / uint64(x) su valori potenzialmente grandi
- **Verifica dinamica:** passa un valore oltre il range del tipo di destinazione
- **Strategia PoC:** uint128(bigValue) tronca senza revert anche in 0.8
- **Correzione:** OpenZeppelin SafeCast

### 🟡 Malleabilita della firma (`signature-malleability` · SWC-117)
- **Severità:** medium
- **Segnali statici:** uso dell'hash della firma come id di univocita
- **Verifica dinamica:** da (r,s) genera (r, n-s) valida con id diverso
- **Strategia PoC:** aggira il set di firme usate con la variante malleabile
- **Correzione:** ECDSA.recover di OZ; non usare la firma come chiave di unicita

### 🟡 Collisione con abi.encodePacked (`encode-packed-collision` · SWC-133)
- **Severità:** medium
- **Segnali statici:** keccak256(abi.encodePacked(a, b)) con argomenti dinamici adiacenti
- **Detector Slither:** encode-packed-collision
- **Verifica dinamica:** ("ab","c") e ("a","bc") producono lo stesso hash
- **Strategia PoC:** forgia due input diversi con lo stesso hash per ingannare un check
- **Correzione:** abi.encode invece di encodePacked

### 🟡 Divisione prima della moltiplicazione (`precision-div-before-mul` · SWC-101)
- **Severità:** medium
- **Segnali statici:** (a / b) * c dove a < b porta a 0
- **Detector Slither:** divide-before-multiply
- **Verifica dinamica:** input che azzera la ricompensa per troncamento
- **Strategia PoC:** reward calcolata a 0 o errata
- **Correzione:** moltiplicare prima di dividere; Math.mulDiv

### 🟡 Uguaglianza stretta su balance/supply (`strict-equality-balance`)
- **Severità:** medium
- **Segnali statici:** require(address(this).balance == x); == su totalSupply
- **Detector Slither:** incorrect-equality
- **Verifica dinamica:** forza ETH con selfdestruct o pre-finanziamento per rompere l'invariante
- **Strategia PoC:** invia 1 wei forzato per bloccare/alterare la logica
- **Correzione:** >= invece di ==; contabilita interna

### 🟡 Ether bloccato (nessun prelievo) (`locked-ether` · SWC-132)
- **Severità:** medium
- **Segnali statici:** contratto payable senza funzione di withdraw
- **Detector Slither:** locked-ether
- **Verifica dinamica:** deposita ETH e verifica che non sia prelevabile
- **Strategia PoC:** fondi permanentemente bloccati (self-DoS)
- **Correzione:** aggiungere withdraw o rimuovere payable

### 🟡 Controllo EOA aggirabile (`eoa-check-bypass`)
- **Severità:** medium
- **Segnali statici:** require(msg.sender.code.length == 0) come difesa
- **Verifica dinamica:** un contratto chiama dal proprio constructor (code.length == 0)
- **Strategia PoC:** bypass del gate 'solo EOA'
- **Correzione:** non affidarsi a questo controllo per la sicurezza

### 🟡 Rischio di centralizzazione (admin onnipotente) (`centralization-risk`)
- **Severità:** medium
- **Segnali statici:** owner EOA che puo mint/pausa/preleva/upgrade senza limiti
- **Strategia PoC:** una singola chiave compromessa svuota il protocollo
- **Correzione:** multisig + timelock, poteri minimi, ruoli separati

### 🟡 ERC20 non standard (nessun valore di ritorno) (`weird-erc20-no-return`)
- **Severità:** medium
- **Segnali statici:** uso dell'interfaccia IERC20 con token come USDT che non ritorna bool
- **Detector Slither:** unchecked-transfer
- **Verifica dinamica:** chiama transfer su un token che non ritorna bool -> revert
- **Strategia PoC:** integrazione che si rompe o si blocca con token non standard
- **Correzione:** SafeERC20 di OpenZeppelin

### 🟡 Decimali non standard assunti a 18 (`nonstandard-decimals`)
- **Severità:** medium
- **Segnali statici:** calcoli che assumono 18 decimali (es. USDC ha 6)
- **Verifica dinamica:** usa un token a 6 decimali e osserva errori di scala
- **Strategia PoC:** sotto/sovrastima di valore per scala errata
- **Correzione:** leggere decimals() e normalizzare

### 🟡 Mancanza di __gap negli upgradeable (`storage-gap-missing`)
- **Severità:** medium
- **Segnali statici:** contratto base upgradeable senza uint256[__gap]
- **Verifica dinamica:** un upgrade che aggiunge variabili rompe il layout dei figli
- **Strategia PoC:** corruzione di storage dopo un upgrade
- **Correzione:** riservare __gap; usare OZ Upgrades che verifica il layout

### 🟡 delete su struct con mapping inefficace (`delete-mapping-ineffective`)
- **Severità:** medium
- **Segnali statici:** delete di una struct che contiene un mapping
- **Verifica dinamica:** il mapping interno resta popolato dopo il delete
- **Strategia PoC:** stato 'cancellato' ancora leggibile/sfruttabile
- **Correzione:** azzerare esplicitamente le chiavi del mapping

### 🟡 Lunghezza array non validata (mismatch) (`unchecked-array-length`)
- **Severità:** medium
- **Segnali statici:** funzioni con piu array di input senza require di uguale lunghezza
- **Verifica dinamica:** passa array di lunghezze diverse e osserva comportamenti errati
- **Strategia PoC:** disallineamento tra indirizzi e importi
- **Correzione:** require(a.length == b.length)

### 🟡 Bit alti sporchi (assembly) (`dirty-high-order-bits`)
- **Severità:** medium
- **Segnali statici:** assembly che non pulisce i bit alti di tipi piccoli/address
- **Verifica dinamica:** input con bit alti non nulli aggira i confronti
- **Strategia PoC:** bypass di un check su address/uint piccoli
- **Correzione:** pulire i bit (and con maschera); assembly memory-safe

### 🟡 Assembly non memory-safe (`memory-safe-assembly`)
- **Severità:** medium
- **Segnali statici:** blocchi assembly che scrivono in memoria senza rispettare il modello
- **Detector Slither:** assembly
- **Verifica dinamica:** corruzione di memoria con ottimizzatore via-IR
- **Strategia PoC:** comportamento indefinito sfruttabile
- **Correzione:** annotare /// @solidity memory-safe-assembly e rispettarlo

### 🟡 Ordine di ereditarieta errato (C3) (`incorrect-inheritance-order` · SWC-125)
- **Severità:** medium
- **Segnali statici:** ordine di ereditarieta che altera l'override atteso
- **Verifica dinamica:** una funzione override chiama l'implementazione sbagliata
- **Strategia PoC:** bypass di un controllo per linearizzazione errata
- **Correzione:** ordinare le basi da piu generica a piu specifica

### 🟡 Errore tipografico (es. =+ invece di +=) (`typographical-error` · SWC-129)
- **Severità:** medium
- **Segnali statici:** =+, =-, confronto == dove serve assegnazione
- **Verifica dinamica:** la variabile non si accumula come previsto
- **Strategia PoC:** contabilita errata sfruttabile
- **Correzione:** review e linter

### 🟡 Gas hardcoded nella call (`hardcoded-gas-call` · SWC-134)
- **Severità:** medium
- **Segnali statici:** transfer/send (2300 gas) o call{gas: N} fisso
- **Verifica dinamica:** il destinatario con fallback costoso fa fallire il trasferimento
- **Strategia PoC:** DoS su contratti con receive() non banale
- **Correzione:** usare call senza limite di gas + check + nonReentrant
- **Esempio:** `examples/vulnerable/KingOfEther.sol`

### 🟡 Dati 'privati' memorizzati on-chain (`onchain-secret` · SWC-136)
- **Severità:** medium
- **Segnali statici:** variabili private usate come segreto (password, seed)
- **Verifica dinamica:** leggi lo slot di storage: private non significa segreto
- **Strategia PoC:** estrai il 'segreto' dallo storage pubblico
- **Correzione:** non memorizzare segreti on-chain; commit-reveal/hash

### 🟡 Mismatch di decimali dell'oracolo (`oracle-decimals-mismatch`)
- **Severità:** medium
- **Segnali statici:** prezzo oracolo usato senza normalizzare i decimali del feed
- **Verifica dinamica:** feed a 8 decimali trattato come 18
- **Strategia PoC:** valore del collaterale sotto/sovrastimato di ordini di grandezza
- **Correzione:** leggere feed.decimals() e normalizzare

### 🟢 Costrutti deprecati/pericolosi (`deprecated-functions` · SWC-111)
- **Severità:** low
- **Segnali statici:** suicide, sha3, block.blockhash, var, throw, callcode
- **Detector Slither:** deprecated-standards
- **Correzione:** usare equivalenti moderni

### 🟢 Visibilita non esplicita (`default-visibility` · SWC-100)
- **Severità:** low
- **Segnali statici:** funzioni/variabili senza specificatore di visibilita
- **Strategia PoC:** funzioni public per default nelle vecchie versioni
- **Correzione:** dichiarare sempre public/external/internal/private

### 🟢 Shadowing di variabili di stato (`shadowing` · SWC-119)
- **Severità:** low
- **Segnali statici:** variabile locale/parametro con lo stesso nome di una di stato
- **Detector Slither:** shadowing-state, shadowing-local
- **Strategia PoC:** logica che agisce sulla variabile sbagliata
- **Correzione:** rinominare; evitare collisioni

### 🟢 Carattere right-to-left override (`rtlo-override` · SWC-130)
- **Severità:** low
- **Segnali statici:** presenza del carattere U+202E nel sorgente
- **Detector Slither:** rtlo
- **Strategia PoC:** ordine di argomenti ingannevole alla lettura
- **Correzione:** vietare caratteri di controllo nel sorgente

### 🟢 Assert violato (invariante rotta) (`assert-violation` · SWC-110)
- **Severità:** low
- **Segnali statici:** assert usato per validare input invece di require
- **Verifica dinamica:** input che viola l'assert (Panic) consumando gas
- **Strategia PoC:** DoS/condizione inattesa
- **Correzione:** require per input, assert solo per invarianti interne

### 🟢 Dipendenza da tx.gasprice/gasleft (`gas-price-dependence`)
- **Severità:** low
- **Segnali statici:** logica basata su tx.gasprice o gasleft()
- **Verifica dinamica:** manipola gas price/limit per alterare l'esito
- **Strategia PoC:** gaming di rimborsi/ricompense legate al gas
- **Correzione:** non legare la logica economica al gas

### ⚪ Pragma flottante (`floating-pragma` · SWC-103)
- **Severità:** info
- **Segnali statici:** pragma solidity ^0.8.0 invece di versione fissa
- **Detector Slither:** solc-version, pragma
- **Correzione:** fissare una versione testata del compilatore

### ⚪ Eventi mancanti su operazioni critiche (`missing-events`)
- **Severità:** info
- **Segnali statici:** cambi di owner/parametri senza emit
- **Detector Slither:** events-access, events-maths
- **Correzione:** emettere eventi per monitorabilita

### ⚪ Versione del compilatore obsoleta/buggata (`outdated-compiler` · SWC-102)
- **Severità:** info
- **Segnali statici:** pragma a versione con bug noti del compilatore
- **Detector Slither:** solc-version
- **Correzione:** usare una versione recente e stabile

### ⚪ Require con condizione errata (`requirement-violation` · SWC-123)
- **Severità:** info
- **Segnali statici:** require su una condizione che non puo essere vera/falsa come atteso
- **Verifica dinamica:** funzione sempre in revert o mai protetta
- **Strategia PoC:** DoS o controllo assente
- **Correzione:** verificare la logica delle condizioni

### ⚪ Codice senza effetti (`code-no-effects` · SWC-135)
- **Severità:** info
- **Segnali statici:** espressioni/assegnazioni che non modificano lo stato previsto
- **Verifica dinamica:** l'operazione attesa non avviene
- **Strategia PoC:** logica di sicurezza di fatto assente
- **Correzione:** review; test di comportamento

### ⚪ Variabili/ritorni inutilizzati (`unused-variables` · SWC-131)
- **Severità:** info
- **Segnali statici:** variabili dichiarate e mai usate, return ignorati
- **Detector Slither:** unused-state, unused-return
- **Strategia PoC:** possibile segnale di logica incompleta
- **Correzione:** rimuovere o usare; controllare i valori di ritorno


## ⚡ Dinamiche (richiedono esecuzione, stato, economia) (37)

### 🔴 Reentrancy (single-function) (`reentrancy` · SWC-107)
- **Severità:** critical
- **Segnali statici:** external call (.call{value}) before state update; CEI violato
- **Detector Slither:** reentrancy-eth, reentrancy-no-eth
- **Verifica dinamica:** contratto attaccante con receive() che rientra; assert profitto
- **Strategia PoC:** deposita, withdraw che rientra nel callback finche il saldo del target > 0
- **Correzione:** Checks-Effects-Interactions + nonReentrant (OZ ReentrancyGuard)
- **Esempio:** `examples/vulnerable/Bank.sol`

### 🔴 Cross-function reentrancy (`cross-function-reentrancy` · SWC-107)
- **Severità:** critical
- **Segnali statici:** piu funzioni condividono stato aggiornato dopo una external call
- **Detector Slither:** reentrancy-eth
- **Verifica dinamica:** nel callback si chiama una funzione DIVERSA (es. transfer) mentre lo stato e inconsistente
- **Strategia PoC:** durante il callback invoca transfer()/approve() che legge saldo non ancora azzerato
- **Correzione:** guardia di reentrancy a livello di contratto, non di singola funzione

### 🔴 Chiamata esterna arbitraria (approval draining) (`arbitrary-external-call` · SWC-112)
- **Severità:** critical
- **Segnali statici:** target.call(data) con target e data da input utente
- **Detector Slither:** arbitrary-send-erc20
- **Verifica dinamica:** una vittima ha dato approve al contratto; l'attaccante gli fa chiamare transferFrom(vittima, attaccante)
- **Strategia PoC:** swapVia(USDC, transferFrom(victim, attacker, amount)) (casi Socket/LI.FI 2024)
- **Correzione:** whitelist di target e selector; mai from != msg.sender

### 🔴 Manipolazione oracolo di prezzo spot (`oracle-spot-manipulation`)
- **Severità:** critical
- **Segnali statici:** getReserves()/balanceOf come fonte di prezzo
- **Verifica dinamica:** fork; flash loan per spostare il prezzo spot in un blocco
- **Strategia PoC:** swap enorme -> borrow sovrastimato -> swap inverso -> profitto
- **Correzione:** Chainlink/TWAP con check di staleness; sequencer feed su L2
- **Esempio:** `examples/vulnerable/SpotOracleLending.sol`

### 🔴 Attacco con flash loan (generico) (`flash-loan-attack`)
- **Severità:** critical
- **Segnali statici:** logica che dipende da saldi/prezzi manipolabili in una tx atomica
- **Verifica dinamica:** fork; prendi flash loan, manipola stato, estrai, rimborsa
- **Strategia PoC:** catena atomica di manipolazione dentro onFlashLoan
- **Correzione:** non fidarsi di stato intra-tx; usare snapshot/TWAP

### 🔴 Governance attaccabile con flash loan (`flash-loan-governance`)
- **Severità:** critical
- **Segnali statici:** potere di voto da balanceOf corrente invece che da snapshot
- **Verifica dinamica:** fork; prendi in prestito token di governance per un blocco e vota
- **Strategia PoC:** flash loan -> quorum -> proposta malevola (caso Beanstalk 2022)
- **Correzione:** ERC20Votes/getPastVotes (snapshot) + timelock

### 🔴 Prezzo LP / virtual_price manipolabile (`lp-token-price-manipulation`)
- **Severità:** critical
- **Segnali statici:** prezzo di un LP token da getReserves/get_virtual_price durante interazioni
- **Verifica dinamica:** fork; manipola le reserve e leggi un prezzo LP falsato (anche read-only reentrancy)
- **Strategia PoC:** gonfia il valore del collaterale LP e prendi in prestito in eccesso
- **Correzione:** fair LP pricing (formula di Alpha), TWAP, check del lock

### 🟠 Read-only reentrancy (`read-only-reentrancy` · SWC-107)
- **Severità:** high
- **Segnali statici:** funzione view usata da terzi come oracolo di prezzo/stato
- **Verifica dinamica:** durante un callback una getPrice()/get_virtual_price() view restituisce un valore falsato letto da un ALTRO protocollo
- **Strategia PoC:** fork; attacca il protocollo consumer mentre il pool e in stato intermedio (caso Curve)
- **Correzione:** controllare il lock del pool prima di leggere; non fidarsi di view durante interazioni

### 🟠 Randomness prevedibile (`weak-randomness` · SWC-120)
- **Severità:** high
- **Segnali statici:** keccak di block.timestamp/prevrandao/blockhash per decidere esiti
- **Detector Slither:** weak-prng
- **Verifica dinamica:** un contratto attaccante calcola lo stesso valore nella stessa tx e partecipa solo se vince
- **Strategia PoC:** predici il numero 'casuale' e agisci in modo atomico
- **Correzione:** Chainlink VRF oppure commit-reveal

### 🟠 DoS con revert su push-payment (`dos-revert-on-push` · SWC-113)
- **Severità:** high
- **Segnali statici:** transfer verso indirizzo arbitrario in un flusso critico (asta, coda)
- **Verifica dinamica:** offerente contratto il cui receive() fa revert blocca l'asta
- **Strategia PoC:** diventa highestBidder con un contratto che rifiuta ETH
- **Correzione:** pull payment: l'utente preleva da se
- **Esempio:** `examples/vulnerable/KingOfEther.sol`

### 🟠 Front-running / sandwich / MEV (`sandwich-frontrun-mev` · SWC-114)
- **Severità:** high
- **Segnali statici:** swap con amountOutMin=0; operazioni price-sensitive in mempool pubblica
- **Verifica dinamica:** simula una tx avversaria prima e dopo quella della vittima
- **Strategia PoC:** compra prima, vendi dopo attorno alla tx vittima
- **Correzione:** slippage minimo, deadline, commit-reveal, private mempool

### 🟠 Inflation attack ERC4626 (primo depositante) (`erc4626-inflation`)
- **Severità:** high
- **Segnali statici:** shares = assets * supply / totalAssets con arrotondamento a difetto
- **Verifica dinamica:** deposita 1 wei, dona token al vault, la vittima riceve 0 share
- **Strategia PoC:** front-run del primo deposito e furto per arrotondamento
- **Correzione:** virtual shares/decimals offset (OZ ERC4626), dead shares, deposito minimo
- **Esempio:** `examples/vulnerable/InflationVault.sol`

### 🟠 msg.value riusato in loop/multicall (`msg-value-in-loop`)
- **Severità:** high
- **Segnali statici:** funzione payable in loop o multicall delegatecall che rilegge msg.value
- **Detector Slither:** msg-value-loop
- **Verifica dinamica:** lo stesso msg.value conteggiato N volte
- **Strategia PoC:** paga una volta, ottieni N (caso Sushi MISO 2021)
- **Correzione:** non usare msg.value in loop; sommare esplicitamente

### 🟠 Prezzo stantio (staleness) dell'oracolo (`price-staleness`)
- **Severità:** high
- **Segnali statici:** latestRoundData() senza check di updatedAt / answeredInRound
- **Verifica dinamica:** forza un prezzo vecchio e verifica che venga usato
- **Strategia PoC:** liquidazioni/prestiti su prezzo non aggiornato
- **Correzione:** require(block.timestamp - updatedAt <= MAX_DELAY); price > 0

### 🟠 Reentrancy cross-contract (`reentrancy-cross-contract` · SWC-107)
- **Severità:** high
- **Segnali statici:** stato condiviso tra piu contratti aggiornato dopo una external call
- **Detector Slither:** reentrancy-eth
- **Verifica dinamica:** rientra in un contratto B collegato mentre A e in stato intermedio
- **Strategia PoC:** sfrutta l'inconsistenza di stato tra due contratti cooperanti
- **Correzione:** guardia condivisa / lock a livello di sistema

### 🟠 Reentrancy via hook ERC777 (tokensReceived) (`erc777-hook-reentrancy` · SWC-107)
- **Severità:** high
- **Segnali statici:** uso di token ERC777 con callback in un flusso non protetto
- **Verifica dinamica:** il callback tokensReceived rientra prima dell'aggiornamento di stato
- **Strategia PoC:** token ERC777 malevolo che rientra nel transfer (caso imBTC/Uniswap)
- **Correzione:** nonReentrant; CEI; diffidare dei token con hook

### 🟠 Reentrancy via onERC721Received (`erc721-safemint-reentrancy` · SWC-107)
- **Severità:** high
- **Segnali statici:** _safeMint/safeTransferFrom prima di aggiornare stato/contatori
- **Verifica dinamica:** il receiver rientra nella mint durante onERC721Received
- **Strategia PoC:** mint multipla oltre il limite per-utente durante il callback
- **Correzione:** aggiornare stato prima di _safeMint; nonReentrant

### 🟠 Redeem/withdraw senza copertura (`unbacked-redeem`)
- **Severità:** high
- **Segnali statici:** prelievo basato su contabilita che puo divergere dagli asset reali
- **Verifica dinamica:** preleva piu di quanto depositato sfruttando errori di contabilita
- **Strategia PoC:** estrai valore oltre la propria quota
- **Correzione:** invarianti sum(shares) <= totalAssets; test di invarianza

### 🟠 Donation attack (manipolazione balanceOf) (`donation-attack`)
- **Severità:** high
- **Segnali statici:** uso di token.balanceOf(this) come stato invece di contabilita interna
- **Verifica dinamica:** invia token direttamente al contratto per alterare i calcoli
- **Strategia PoC:** donazione che gonfia il valore di una share / rompe un'invariante
- **Correzione:** contabilita interna; non fidarsi di balanceOf
- **Esempio:** `examples/vulnerable/InflationVault.sol`

### 🟠 Manipolazione della prima liquidita (`first-liquidity-manipulation`)
- **Severità:** high
- **Segnali statici:** pool/vault appena creato con liquidita nulla o minima
- **Verifica dinamica:** sii il primo fornitore e manipola il rapporto iniziale
- **Strategia PoC:** imposta un rapporto estremo per danneggiare i depositanti successivi
- **Correzione:** liquidita iniziale minima/bruciata, bootstrap controllato

### 🟠 Oracolo su pool a bassa liquidita (`low-liquidity-oracle`)
- **Severità:** high
- **Segnali statici:** prezzo da un pool con poca liquidita / poco volume
- **Verifica dinamica:** sposta il prezzo con capitale modesto (senza flash loan)
- **Strategia PoC:** manipolazione economica di un oracolo sottile
- **Correzione:** fonti multiple, soglie di liquidita minima, TWAP lunghi

### 🟠 Errore nella logica di liquidazione (`liquidation-logic-error`)
- **Severità:** high
- **Segnali statici:** soglie/incentivi di liquidazione calcolati in modo errato
- **Verifica dinamica:** posizione che non si puo liquidare o liquidabile ingiustamente
- **Strategia PoC:** estrai valore dal bonus di liquidazione o blocca le liquidazioni
- **Correzione:** test di invarianza sulla solvibilita; bonus limitati

### 🟠 Token double-entry-point (`double-entry-token`)
- **Severità:** high
- **Segnali statici:** token con due indirizzi (proxy+legacy) in una whitelist/sweeper
- **Verifica dinamica:** usa l'entry point alternativo per aggirare un check sul token
- **Strategia PoC:** sweep/drain tramite il secondo indirizzo (caso TUSD/Compound)
- **Correzione:** normalizzare gli indirizzi dei token; evitare sweeper generici

### 🟠 Bypass del timelock (`timelock-bypass`)
- **Severità:** high
- **Segnali statici:** funzioni privilegiate che aggirano il timelock della governance
- **Verifica dinamica:** esegui un'azione admin senza attendere il delay
- **Strategia PoC:** percorso alternativo che non passa dal timelock
- **Correzione:** far passare TUTTE le azioni critiche dal timelock

### 🟠 Reentrancy nell'esecuzione di una proposta (`governance-proposal-reentrancy` · SWC-107)
- **Severità:** high
- **Segnali statici:** execute() che chiama target esterni senza guardia
- **Detector Slither:** reentrancy-eth
- **Verifica dinamica:** una proposta rientra per rieseguirsi o alterare lo stato di voto
- **Strategia PoC:** doppia esecuzione o manipolazione durante l'execute
- **Correzione:** nonReentrant; marcare la proposta eseguita prima della call

### 🟠 Front-run dell'inizializzazione (`front-run-initialization` · SWC-114)
- **Severità:** high
- **Segnali statici:** deploy e initialize in transazioni separate
- **Verifica dinamica:** un bot chiama initialize() tra il deploy e la init legittima
- **Strategia PoC:** l'attaccante si inizializza come owner del contratto appena deployato
- **Correzione:** inizializzare nello stesso tx del deploy (factory) o con accesso ristretto

### 🟡 DoS per loop illimitato (gas) (`dos-unbounded-loop` · SWC-128)
- **Severità:** medium
- **Segnali statici:** for su array di lunghezza non limitata controllata dall'utente
- **Detector Slither:** costly-loop
- **Verifica dinamica:** riempi l'array finche la funzione supera il block gas limit
- **Strategia PoC:** registra molti elementi per bloccare l'iterazione
- **Correzione:** paginazione, limiti, pull pattern

### 🟡 Arrotondamento a favore dell'utente (`rounding-direction`)
- **Severità:** medium
- **Segnali statici:** arrotondamento non esplicito in deposit/withdraw/mint/redeem
- **Verifica dinamica:** sfrutta l'arrotondamento ripetuto per estrarre valore
- **Strategia PoC:** molti cicli deposita/preleva accumulando il resto a favore dell'attaccante
- **Correzione:** arrotondare sempre a favore del protocollo (Math.Rounding)

### 🟡 Gas griefing (regola 63/64) e returnbomb (`gas-griefing-6364` · SWC-126)
- **Severità:** medium
- **Segnali statici:** call esterna di cui si ignora il gas / si copia il returndata
- **Verifica dinamica:** callee che consuma gas o restituisce dati enormi (returnbomb)
- **Strategia PoC:** blocca o fa fallire il chiamante con un returndata gigante
- **Correzione:** limitare il gas, non copiare returndata non fidato (excessivelySafeCall)

### 🟡 Race condition dell'approve ERC20 (`approve-race` · SWC-114)
- **Severità:** medium
- **Segnali statici:** approve() che sovrascrive un'allowance esistente non nulla
- **Verifica dinamica:** spende la vecchia allowance prima e la nuova dopo (front-run)
- **Strategia PoC:** doppia spesa dell'allowance
- **Correzione:** increaseAllowance/decreaseAllowance; approve(0) prima

### 🟡 Assunzioni errate su token fee-on-transfer/rebasing (`fee-on-transfer-rebasing`)
- **Severità:** medium
- **Segnali statici:** balances += amount dopo transferFrom senza misurare il ricevuto
- **Verifica dinamica:** usa un token con fee del 2%; contabilita sovrastimata
- **Strategia PoC:** disallineamento tra accredito interno e saldo reale
- **Correzione:** misurare balanceAfter - balanceBefore

### 🟡 Invariante rotta da Ether forzato (`forced-ether-invariant`)
- **Severità:** medium
- **Segnali statici:** logica basata su address(this).balance esatto
- **Verifica dinamica:** selfdestruct o pre-finanziamento inviano ETH non contabilizzato
- **Strategia PoC:** rompe invarianti di contabilita (EIP-6780: selfdestruct invia comunque)
- **Correzione:** contabilita interna (totalDeposited), non balance

### 🟡 Just-in-time (JIT) liquidity (`jit-liquidity`)
- **Severità:** medium
- **Segnali statici:** distribuzione fee proporzionale alla liquidita istantanea
- **Verifica dinamica:** aggiungi liquidita subito prima di uno swap e toglila subito dopo
- **Strategia PoC:** cattura le fee di uno swap senza rischio di mercato
- **Correzione:** lock temporale sulla liquidita, modelli fee resistenti

### 🟡 Errore accrual interessi/ricompense (`interest-accrual-error`)
- **Severità:** medium
- **Segnali statici:** indice di accrual aggiornato in modo incoerente
- **Verifica dinamica:** deposita/preleva attorno all'update per catturare reward non dovute
- **Strategia PoC:** front-run della distribuzione reward
- **Correzione:** accrual prima di ogni interazione; checkpoint per-utente

### 🟡 Doppio conteggio dei voti (delega) (`vote-double-count`)
- **Severità:** medium
- **Segnali statici:** potere di voto sommato sia al delegante sia al delegato
- **Verifica dinamica:** trasferisci token dopo lo snapshot e rivota
- **Strategia PoC:** gonfia il peso di voto oltre il saldo reale
- **Correzione:** ERC20Votes con checkpoint corretti

### 🟡 delegatecall/call in loop (multicall payable) (`delegatecall-in-loop`)
- **Severità:** medium
- **Segnali statici:** loop di delegatecall su funzioni payable
- **Detector Slither:** delegatecall-loop
- **Verifica dinamica:** msg.value riletto a ogni iterazione
- **Strategia PoC:** riuso del valore in una multicall
- **Correzione:** evitare payable in multicall delegatecall

### 🟢 Dipendenza dal timestamp del blocco (`timestamp-dependence` · SWC-116)
- **Severità:** low
- **Segnali statici:** block.timestamp usato per esiti sensibili al secondo
- **Detector Slither:** timestamp
- **Verifica dinamica:** il validatore puo spostare il timestamp di qualche secondo
- **Strategia PoC:** manipolazione marginale degli esiti temporali
- **Correzione:** tolleranze ampie; non usare per randomness


## ⛓️ A livello blockchain / infrastruttura (8)

### 🔴 Verifica incompleta dei messaggi di bridge (`bridge-message-verification`)
- **Severità:** critical
- **Segnali statici:** accettazione di messaggi/root senza verifica robusta delle firme dei validatori
- **Verifica dinamica:** forgia un messaggio con root/firma non valida accettata
- **Strategia PoC:** root zero accettata (Nomad 2022) / verifica firme aggirata (Wormhole 2022)
- **Correzione:** verifica rigorosa di firme/merkle proof; init corretta delle root fidate

### 🟠 Replay cross-chain (`cross-chain-replay`)
- **Severità:** high
- **Segnali statici:** firme/messaggi senza chainid nel dominio
- **Verifica dinamica:** riusa su chain B un messaggio valido su chain A
- **Strategia PoC:** replica dell'azione su piu chain
- **Correzione:** includere block.chainid nel domain separator EIP-712

### 🟠 Contratti metamorfici (CREATE2 + selfdestruct) (`create2-metamorphic`)
- **Severità:** high
- **Segnali statici:** dipendenza dall'immutabilita del bytecode a un indirizzo CREATE2
- **Verifica dinamica:** selfdestruct e ridistribuzione di bytecode diverso allo stesso indirizzo
- **Strategia PoC:** sostituisci la logica dietro un indirizzo ritenuto fidato (pre-Cancun)
- **Correzione:** non assumere immutabilita del codice; verificare codehash

### 🟠 Fiducia errata nel messenger L1<->L2 (`cross-domain-messenger`)
- **Severità:** high
- **Segnali statici:** check su msg.sender invece che su xDomainMessageSender
- **Verifica dinamica:** un mittente arbitrario impersona un messaggio cross-domain
- **Strategia PoC:** falsifica l'origine di un messaggio tra L1 e L2
- **Correzione:** verificare xDomainMessageSender() e il messenger corretto

### 🟡 Downtime del sequencer L2 (`l2-sequencer-downtime`)
- **Severità:** medium
- **Segnali statici:** lettura oracolo su L2 senza check del sequencer uptime feed
- **Verifica dinamica:** prezzi stantii durante downtime del sequencer
- **Strategia PoC:** liquidazioni/prezzi errati durante il ripristino
- **Correzione:** controllare il sequencer uptime feed (Chainlink L2) + grace period

### 🟡 Rischio di reorg / finalita (`reorg-risk`)
- **Severità:** medium
- **Segnali statici:** azioni irreversibili basate su conferme recenti; address predetto da CREATE
- **Verifica dinamica:** un reorg annulla il deposito ma non l'azione dipendente
- **Strategia PoC:** sfrutta la riorganizzazione della catena tra deposito e azione
- **Correzione:** attendere conferme/finalita adeguate; CREATE2 con salt

### 🟡 Censura/ordinamento dei validatori (MEV) (`validator-censorship`)
- **Severità:** medium
- **Segnali statici:** dipendenza da inclusione tempestiva / ordine delle tx
- **Verifica dinamica:** un validatore ritarda o riordina le tx a proprio vantaggio
- **Strategia PoC:** censura di liquidazioni/riscatti sensibili al tempo
- **Correzione:** finestre temporali ampie, meccanismi anti-censura, private orderflow

### 🟢 Ritardo/finalita dei prelievi su rollup (`l2-withdrawal-delay`)
- **Severità:** low
- **Segnali statici:** assunzione di prelievi istantanei da un optimistic rollup
- **Verifica dinamica:** il periodo di challenge rende i fondi non disponibili
- **Strategia PoC:** assunzioni di liquidita errate durante il challenge window
- **Correzione:** considerare finalita e bridge con liquidita
