// Prova DINAMICA (cargo test) di un bug di overflow in un contratto NEAR (Rust).
// In build release l'overflow su u128 NON panica: wrappa, come su mainnet.
// Eseguito dal framework via l'adattatore NEAR (run_dynamic_logic).
pub struct Bank {
    pub balance: u128,
}

impl Bank {
    // VULNERABILE: nessun checked_add
    pub fn deposit(&mut self, amount: u128) {
        self.balance += amount;
    }

    // FIX
    pub fn deposit_safe(&mut self, amount: u128) -> Option<()> {
        self.balance = self.balance.checked_add(amount)?;
        Some(())
    }
}

#[cfg(test)]
mod proof {
    use super::*;

    #[test]
    fn overflow_is_silent_in_release() {
        let mut b = Bank { balance: u128::MAX };
        b.deposit(1); // in release non panica
        assert_eq!(b.balance, 0, "overflow silenzioso dimostrato (wrap a 0)");
    }

    #[test]
    fn checked_version_rejects() {
        let mut b = Bank { balance: u128::MAX };
        assert!(b.deposit_safe(1).is_none(), "il fix con checked_add blocca l'overflow");
    }
}
