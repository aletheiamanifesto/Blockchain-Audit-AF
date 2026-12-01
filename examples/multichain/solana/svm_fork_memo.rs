// FORK LOCALE di Solana: esegue offline, in litesvm, il bytecode di un programma
// REALE clonato dalla mainnet. L'ELF viene iniettato come src/program.so dal
// framework (adapters/nonevm.py::run_fork_svm), che lo scarica via RPC.
// Qui l'esempio usa SPL Memo. Verificato: 1 passed (log + compute units reali).
#[cfg(test)]
mod fork {
    use litesvm::LiteSVM;
    use solana_sdk::{
        instruction::Instruction,
        message::Message,
        pubkey::Pubkey,
        signature::{Keypair, Signer},
        transaction::Transaction,
    };
    use std::str::FromStr;

    // ELF clonato dalla MAINNET, iniettato dal runner del fork.
    const PROGRAM_ELF: &[u8] = include_bytes!("program.so");

    #[test]
    fn fork_runs_cloned_mainnet_program() {
        let memo_id = Pubkey::from_str("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").unwrap();

        let mut svm = LiteSVM::new();
        svm.add_program(memo_id, PROGRAM_ELF); // carica il bytecode reale clonato

        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();

        let ix = Instruction::new_with_bytes(memo_id, b"ciao dal fork locale di Solana", vec![]);
        let msg = Message::new(&[ix], Some(&payer.pubkey()));
        let tx = Transaction::new(&[&payer], msg, svm.latest_blockhash());

        let meta = svm.send_transaction(tx).expect("il programma clonato deve eseguire in locale");
        assert!(meta.logs.join("\n").contains("Memo"), "atteso un log del programma Memo");
    }
}
