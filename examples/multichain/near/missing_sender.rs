// DIDATTICO (NEAR): funzione privilegiata senza verifica del chiamante + overflow.
use near_sdk::near_bindgen;

#[near_bindgen]
pub struct Contract {
    pub owner: String,
    pub balance: u128,
}

#[near_bindgen]
impl Contract {
    // ← nessun check su env::predecessor_account_id(): chiunque cambia owner
    pub fn set_owner(&mut self, new_owner: String) {
        self.owner = new_owner;
    }

    pub fn deposit(&mut self, amount: u128) {
        self.balance += amount; // ← nessun checked_add
    }
}
