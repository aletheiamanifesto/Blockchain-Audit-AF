// BUILDER DI ISTRUZIONI TIPIZZATO: compone transazioni con i costruttori tipizzati
// dell'ecosistema (spl_token::instruction::*) invece dei byte grezzi.
// Flusso completo sul fork: crea mint -> crea token account -> mint_to -> verifica
// il saldo (unpack tipizzato). Il programma SPL Token reale è clonato dalla mainnet
// (fork_setup.rs, iniettato da run_fork_svm_exploit con clone_program_ids).
#[cfg(test)]
mod spl_typed {
    use litesvm::LiteSVM;
    use solana_sdk::{
        message::Message,
        program_pack::Pack,
        signature::{Keypair, Signer},
        system_instruction,
        transaction::Transaction,
    };
    use spl_token::instruction as ti;
    use spl_token::state::{Account as TokenAccount, Mint};

    include!("fork_setup.rs"); // aggiunge il programma SPL Token clonato

    #[test]
    fn typed_spl_token_flow() {
        let mut svm = LiteSVM::new();
        load_fork(&mut svm);

        let tp = spl_token::id();
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();

        let mint = Keypair::new();
        let holder = Keypair::new();
        let token_acc = Keypair::new();

        // 1) mint: create_account + initialize_mint (TIPIZZATI)
        let ixs = vec![
            system_instruction::create_account(
                &payer.pubkey(), &mint.pubkey(), 10_000_000, Mint::LEN as u64, &tp),
            ti::initialize_mint(&tp, &mint.pubkey(), &payer.pubkey(), None, 6).unwrap(),
        ];
        let tx = Transaction::new(&[&payer, &mint],
            Message::new(&ixs, Some(&payer.pubkey())), svm.latest_blockhash());
        svm.send_transaction(tx).expect("init mint");

        // 2) token account: create_account + initialize_account (TIPIZZATI)
        let ixs = vec![
            system_instruction::create_account(
                &payer.pubkey(), &token_acc.pubkey(), 10_000_000, TokenAccount::LEN as u64, &tp),
            ti::initialize_account(&tp, &token_acc.pubkey(), &mint.pubkey(), &holder.pubkey()).unwrap(),
        ];
        let tx = Transaction::new(&[&payer, &token_acc],
            Message::new(&ixs, Some(&payer.pubkey())), svm.latest_blockhash());
        svm.send_transaction(tx).expect("init account");

        // 3) mint_to (TIPIZZATO): payer è la mint authority
        let ix = ti::mint_to(&tp, &mint.pubkey(), &token_acc.pubkey(), &payer.pubkey(), &[], 1_000_000).unwrap();
        let tx = Transaction::new(&[&payer],
            Message::new(&[ix], Some(&payer.pubkey())), svm.latest_blockhash());
        svm.send_transaction(tx).expect("mint_to");

        // INVARIANTE: saldo = 1_000_000 (letto con unpack tipizzato)
        let acc = svm.get_account(&token_acc.pubkey()).unwrap();
        let parsed = TokenAccount::unpack(&acc.data).unwrap();
        assert_eq!(parsed.amount, 1_000_000, "saldo atteso via builder tipizzato");
    }
}
