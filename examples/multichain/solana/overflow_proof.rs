// Prova DINAMICA (cargo test) del bug di overflow Solana/Rust.
// In build release l'overflow NON panica: wrappa silenziosamente, come sulla mainnet.
// Esegui via il framework (CargoRunner) o: cargo test --release
pub struct Pool {
    pub supply: u64,
}

impl Pool {
    // VULNERABILE: nessun checked_add -> in release l'overflow e silenzioso
    pub fn mint(&mut self, amount: u64) {
        self.supply += amount;
    }

    // FIX: checked_add rifiuta l'overflow
    pub fn mint_safe(&mut self, amount: u64) -> Option<()> {
        self.supply = self.supply.checked_add(amount)?;
        Some(())
    }
}

#[cfg(test)]
mod proof {
    use super::*;

    #[test]
    fn overflow_is_silent_in_release() {
        let mut p = Pool { supply: u64::MAX };
        p.mint(1); // in release non panica
        assert_eq!(p.supply, 0, "overflow silenzioso dimostrato (wrap a 0)");
    }

    #[test]
    fn checked_version_rejects() {
        let mut p = Pool { supply: u64::MAX };
        assert!(p.mint_safe(1).is_none(), "il fix con checked_add blocca l'overflow");
    }
}
