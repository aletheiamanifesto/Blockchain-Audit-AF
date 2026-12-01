// DIDATTICO (Move/Aptos): ability errate su un tipo di valore.
module demo::bad_coin {
    // ← 'copy' e 'drop' su un tipo che rappresenta valore: permette di duplicare/scartare
    struct Coin has copy, drop, store {
        value: u64,
    }

    public fun mint(value: u64): Coin {
        Coin { value }
    }
}
