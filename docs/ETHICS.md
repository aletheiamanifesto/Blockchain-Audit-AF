# Uso responsabile

Questo framework genera exploit funzionanti. È uno strumento dual-use: lo stesso
PoC che dimostra un bug a chi difende può fare danni se usato contro sistemi di
terzi senza autorizzazione.

## Consentito

- Audit di contratti **tuoi** o di clienti che ti hanno ingaggiato.
- **Bug bounty** con scope esplicito e scritto (Immunefi, programmi dei protocolli).
- **CTF** e wargame: Ethernaut, Damn Vulnerable DeFi, Paradigm CTF.
- **Ricerca** su contratti di test, fork locali, testnet.
- Analisi di exploit **già avvenuti e pubblici**, a fini di studio.

## Non consentito

- Attaccare contratti in produzione senza autorizzazione, anche solo "per provare".
- Usare un PoC su mainnet fuori da un programma di bug bounty.
- Divulgare una vulnerabilità prima di una responsible disclosure al progetto.

## Responsible disclosure

Se trovi un bug reale in un contratto di terzi:
1. **Non** sfruttarlo.
2. Contatta il team tramite il canale di security (spesso `security@` o Immunefi).
3. Concedi tempo ragionevole per la patch prima di pubblicare.

L'autore del framework non è responsabile dell'uso improprio da parte di terzi.
