"""Fork locale di Solana: clona il bytecode di un programma reale dalla mainnet
(via RPC, read-only) per caricarlo poi in un SVM locale (litesvm) ed eseguirlo
offline — l'equivalente del fork EVM.

Questo modulo fa solo il CLONE (fetch dell'ELF). L'esecuzione offline avviene nel
runner litesvm (adapters/nonevm.py::run_fork_svm), con l'ELF passato come file.
"""
from __future__ import annotations

import base64

import requests

TIMEOUT = 30
_LOADER_V2 = {"BPFLoader2111111111111111111111111111111111",
              "BPFLoader1111111111111111111111111111111111"}
_LOADER_UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111"
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def _get_account(pubkey: str, rpc_url: str) -> dict:
    resp = requests.post(rpc_url, timeout=TIMEOUT, headers={"Content-Type": "application/json"},
                         json={"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
                               "params": [pubkey, {"encoding": "base64"}]})
    resp.raise_for_status()
    val = resp.json().get("result", {}).get("value")
    if val is None:
        raise RuntimeError(f"account non trovato: {pubkey}")
    return val


def fetch_accounts(pubkeys: list[str], rpc_url: str) -> list[dict]:
    """Clona lo STATO reale di account mainnet (dati + owner + lamports), read-only."""
    resp = requests.post(rpc_url, timeout=TIMEOUT, headers={"Content-Type": "application/json"},
                         json={"jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts",
                               "params": [pubkeys, {"encoding": "base64"}]})
    resp.raise_for_status()
    values = resp.json().get("result", {}).get("value", [])
    out: list[dict] = []
    for pk, val in zip(pubkeys, values):
        if val is None:
            raise RuntimeError(f"account non trovato: {pk}")
        out.append({
            "pubkey": pk,
            "lamports": int(val["lamports"]),
            "owner": val["owner"],
            "executable": bool(val["executable"]),
            "data": base64.b64decode(val["data"][0]),
        })
    return out


def render_fork_loader(accounts: list[dict]) -> tuple[str, dict[str, bytes]]:
    """Genera il sorgente Rust `load_fork(svm)` che inietta in litesvm gli account
    clonati, più i file binari dei loro dati. Da includere con include!() nel test."""
    files: dict[str, bytes] = {}
    lines = [
        "pub fn load_fork(svm: &mut litesvm::LiteSVM) {",
        "    use solana_sdk::account::Account;",
        "    use solana_sdk::pubkey::Pubkey;",
        "    use std::str::FromStr;",
    ]
    for i, a in enumerate(accounts):
        fn = f"acc_{i}.bin"
        files[fn] = a["data"]
        lines.append(
            f'    svm.set_account(Pubkey::from_str("{a["pubkey"]}").unwrap(), '
            f'Account {{ lamports: {a["lamports"]}, data: include_bytes!("{fn}").to_vec(), '
            f'owner: Pubkey::from_str("{a["owner"]}").unwrap(), '
            f'executable: {str(a["executable"]).lower()}, rent_epoch: 0 }}).unwrap();'
        )
    lines.append("}")
    return "\n".join(lines), files


def render_fork_setup(programs: list[tuple[str, bytes]],
                      accounts: list[dict]) -> tuple[str, dict[str, bytes]]:
    """Genera `load_fork(svm)` che carica PROGRAMMI (bytecode) e ACCOUNT di stato
    clonati in un SVM litesvm. Da includere con include!() nel test d'attacco."""
    files: dict[str, bytes] = {}
    lines = [
        "pub fn load_fork(svm: &mut litesvm::LiteSVM) {",
        "    use solana_sdk::account::Account;",
        "    use solana_sdk::pubkey::Pubkey;",
        "    use std::str::FromStr;",
    ]
    for i, (pid, elf) in enumerate(programs):
        fn = f"prog_{i}.so"
        files[fn] = elf
        lines.append(
            f'    svm.add_program(Pubkey::from_str("{pid}").unwrap(), &include_bytes!("{fn}")[..]);'
        )
    for j, a in enumerate(accounts):
        fn = f"acc_{j}.bin"
        files[fn] = a["data"]
        lines.append(
            f'    svm.set_account(Pubkey::from_str("{a["pubkey"]}").unwrap(), '
            f'Account {{ lamports: {a["lamports"]}, data: include_bytes!("{fn}").to_vec(), '
            f'owner: Pubkey::from_str("{a["owner"]}").unwrap(), '
            f'executable: {str(a["executable"]).lower()}, rent_epoch: 0 }}).unwrap();'
        )
    lines.append("}")
    return "\n".join(lines), files


def fetch_program_elf(program_id: str, rpc_url: str) -> bytes:
    """Scarica l'ELF del programma deployato. Gestisce BPFLoader2 (dati = ELF) e
    BPFLoaderUpgradeable (ELF nell'account ProgramData)."""
    acc = _get_account(program_id, rpc_url)
    if not acc.get("executable"):
        raise ValueError(f"{program_id} non e un programma (executable=false)")
    owner = acc["owner"]
    data = base64.b64decode(acc["data"][0])
    if owner in _LOADER_V2:
        return data                       # ELF diretto
    if owner == _LOADER_UPGRADEABLE:
        # Program account: tag(4) + programdata pubkey(32)
        pd_pubkey = _b58encode(data[4:36])
        pd = _get_account(pd_pubkey, rpc_url)
        pd_data = base64.b64decode(pd["data"][0])
        # ProgramData header: tag(4) + slot(8) + option+authority(1+32) = 45 byte
        return pd_data[45:]
    raise ValueError(f"loader non gestito: {owner}")
