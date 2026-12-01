# Catalogo delle vulnerabilità

Generato da `src/baaf/knowledge/catalog.json` via `scripts/gen_vuln_doc.py`. Non modificare a mano: modifica il JSON e rigenera.

**Totale: 51 voci.** Classi: static (codice), dynamic (runtime/economia), blockchain (infrastruttura).


## 🔍 Statiche (rilevabili leggendo il codice) (27)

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

### 🔴 Delegatecall a destinazione arbitraria (`arbitrary-delegatecall` · SWC-112)
- **Severità:** critical
- **Segnali statici:** delegatecall(target) con target da input utente
- **Detector Slither:** controlled-delegatecall
- **Verifica dinamica:** fornisci un contratto Evil con lo stesso layout che sovrascrive owner
- **Strategia PoC:** exec(evil, abi.encodeCall(Evil.pwn,(attacker)))
- **Correzione:** mai delegatecall verso indirizzi non fidati; whitelist

### 🔴 selfdestruct non protetto (suicidal) (`selfdestruct-exposed` · SWC-106)
- **Severità:** critical
- **Segnali statici:** selfdestruct raggiungibile senza access control
- **Detector Slither:** suicidal
- **Verifica dinamica:** chiama la funzione che fa selfdestruct da un indirizzo random
- **Strategia PoC:** distruggi il contratto / congela fondi (caso Parity 2017)
- **Correzione:** proteggere con onlyOwner; evitare selfdestruct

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

### 🟠 ecrecover restituisce address(0) (`ecrecover-zero` · SWC-117)
- **Severità:** high
- **Segnali statici:** require(ecrecover(...) == signer) con signer potenzialmente 0
- **Verifica dinamica:** firma invalida -> ecrecover 0; se signer non inizializzato passa
- **Strategia PoC:** firma malformata quando signer==address(0)
- **Correzione:** ECDSA.recover di OZ (rifiuta 0 e s alto); controllare signer != 0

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


## ⚡ Dinamiche (richiedono esecuzione, stato, economia) (20)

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

### 🟢 Dipendenza dal timestamp del blocco (`timestamp-dependence` · SWC-116)
- **Severità:** low
- **Segnali statici:** block.timestamp usato per esiti sensibili al secondo
- **Detector Slither:** timestamp
- **Verifica dinamica:** il validatore puo spostare il timestamp di qualche secondo
- **Strategia PoC:** manipolazione marginale degli esiti temporali
- **Correzione:** tolleranze ampie; non usare per randomness


## ⛓️ A livello blockchain / infrastruttura (4)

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
