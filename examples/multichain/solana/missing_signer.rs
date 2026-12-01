// Programma Solana DIDATTICO e VULNERABILE (non usare).
// Problemi: authority non firmataria, account senza owner check, CPI arbitraria,
// aritmetica senza checked_*.
use solana_program::account_info::AccountInfo;
use solana_program::program::invoke;

pub fn withdraw(accounts: &[AccountInfo], amount: u64) {
    let vault = &accounts[0];
    let authority = &accounts[1]; // ← nessun Signer / is_signer: chiunque passa un account
    let token_program = &accounts[2];

    // ← owner non verificato su `vault`
    let mut balance = read_balance(vault);
    balance -= amount; // ← nessun checked_sub: underflow silenzioso in release

    // ← CPI verso un program_id preso dagli account, non verificato
    invoke(
        &build_transfer_ix(token_program.key, authority.key, amount),
        accounts,
    ).unwrap();

    write_balance(vault, balance);
}

fn read_balance(_a: &AccountInfo) -> u64 { 0 }
fn write_balance(_a: &AccountInfo, _b: u64) {}
fn build_transfer_ix(_p: &solana_program::pubkey::Pubkey, _a: &solana_program::pubkey::Pubkey, _x: u64)
    -> solana_program::instruction::Instruction { unimplemented!() }
