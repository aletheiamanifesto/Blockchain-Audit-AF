// FORK DI STATO Solana: clona lo STATO REALE di account mainnet (non solo il codice)
// in un SVM locale. Qui clona il mint di USDC e verifica, dentro litesvm, che i dati
// reali siano presenti (layout SPL Mint: decimals all'offset 44 = 6 per USDC).
// `fork_accounts.rs` e i dati (acc_*.bin) sono iniettati dal framework
// (adapters/nonevm.py::run_fork_svm_state), che li scarica via RPC.
#[cfg(test)]
mod state_fork {
    use litesvm::LiteSVM;
    use solana_sdk::pubkey::Pubkey;
    use std::str::FromStr;

    include!("fork_accounts.rs"); // porta load_fork(&mut svm)

    #[test]
    fn real_mainnet_state_in_local_svm() {
        let mut svm = LiteSVM::new();
        load_fork(&mut svm); // inietta lo stato reale clonato dalla mainnet

        let usdc_mint = Pubkey::from_str("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
        let acc = svm.get_account(&usdc_mint).expect("mint USDC clonato presente nel SVM locale");

        // SPL Token Mint: 82 byte; decimals all'offset 44
        assert!(acc.data.len() >= 45, "dati del mint presenti");
        assert_eq!(acc.data[44], 6, "decimali reali di USDC = 6 (stato vero clonato)");
        println!("USDC mint clonato: {} byte, decimals={}", acc.data.len(), acc.data[44]);
    }
}
