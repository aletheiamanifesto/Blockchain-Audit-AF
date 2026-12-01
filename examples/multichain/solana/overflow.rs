// DIDATTICO: overflow aritmetico non controllato (Solana/Rust release).
pub struct Pool { pub supply: u64 }

impl Pool {
    pub fn mint(&mut self, amount: u64) {
        self.supply += amount; // ← nessun checked_add: overflow silenzioso in release
    }
}
