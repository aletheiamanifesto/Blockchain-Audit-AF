// DIDATTICO (Move/Aptos): entry fun privilegiata senza verifica del signer.
module demo::bad_vault {
    struct Vault has key { balance: u64 }

    // ← nessun controllo su signer::address_of(account): chiunque può prelevare
    public entry fun withdraw(account: &signer, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(@demo);
        v.balance = v.balance - amount;
        // ... trasferimento ...
    }
}
