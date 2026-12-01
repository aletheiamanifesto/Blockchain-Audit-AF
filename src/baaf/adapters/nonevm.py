"""Adattatori per le famiglie non-EVM.

Oggi forniscono l'analisi STATICA (detector a pattern per Rust/Move) in modo reale.
Il collaudo DINAMICO (fork/fuzz) richiede le toolchain native non installabili qui
(Anchor/Trident per Solana, Move Prover per Aptos/Sui, SDK NEAR/CosmWasm): per
quello dynamic_capable() è False con un messaggio guida.

Il recupero del sorgente on-chain per queste famiglie non è uniforme come su EVM
(spesso c'è solo il bytecode), quindi fetch_source lavora su file locali: passa un
file o una cartella del progetto.
"""
from __future__ import annotations

from ..chains import Family
from ..executor.cargo_runner import CargoResult, CargoRunner
from ..models import ContractSource, StaticHint
from ..static import run_patterns
from ..static.multichain_patterns import run_family_patterns

# Famiglie basate su Rust: hanno un livello dinamico via cargo (logica del programma).
_RUST_FAMILIES = {Family.SVM, Family.WASM}

# Dipendenze per il runtime SVM reale (solana-program-test), via crates.io.
_SVM_DEPS = {"solana-program": "2"}
_SVM_DEV_DEPS = {
    "solana-program-test": "2",
    "solana-sdk": "2",
    "tokio": '{ version = "1", features = ["macros", "rt-multi-thread"] }',
}

# Dipendenze per il FORK LOCALE (litesvm): carica bytecode clonato ed esegue offline.
_LITESVM_DEV_DEPS = {"litesvm": "0.6", "solana-sdk": "2"}

# estensioni sorgenti e toolchain per famiglia
_FAMILY_META = {
    Family.SVM: ((".rs",), "Solana: usa `anchor test` / solana-test-validator e il fuzzer Trident."),
    Family.MOVE: ((".move",), "Aptos/Sui: usa il compilatore Move e il Move Prover."),
    Family.WASM: ((".rs",), "NEAR/CosmWasm: usa l'SDK e i test harness Rust nativi."),
    Family.TVM: ((".sol",), "Tron: usa TronBox/TronWeb e un nodo Tron (il fork Foundry non si applica)."),
}


class FamilyStaticAdapter:
    """Adattatore che fornisce analisi statica per una famiglia non-EVM."""

    def __init__(self, family: Family):
        self.family = family
        self.exts, self._dyn_note = _FAMILY_META[family]

    def supported(self) -> bool:
        return True  # analisi statica disponibile

    def fetch_source(self, address: str, chain_key: str) -> ContractSource:
        raise NotImplementedError(
            f"Recupero on-chain non disponibile per la famiglia '{self.family.value}'. "
            "Fornisci il sorgente locale (load_local(path, exts=...))."
        )

    def static_analyze(self, source: ContractSource) -> list[StaticHint]:
        if self.family == Family.TVM:
            # Tron è Solidity: riusa i detector EVM, con nota sulle differenze TVM.
            return run_patterns(source)
        return run_family_patterns(source, self.family.value)

    def dynamic_capable(self) -> bool:
        # Rust (Solana/NEAR): livello dinamico di LOGICA via cargo, se disponibile.
        if self.family in _RUST_FAMILIES:
            return CargoRunner().available()
        return False

    def dynamic_guidance(self) -> str:
        if self.family in _RUST_FAMILIES:
            return ("Livello dinamico di logica via `cargo test` (compila ed esegue il "
                    "codice Rust, overflow silenzioso in release come su mainnet). "
                    "Il runtime SVM/sandbox completo richiede ancora le toolchain native.")
        return self._dyn_note

    def run_dynamic_logic(self, lib_rs: str, deps: dict[str, str] | None = None,
                          release: bool = True, overflow_checks: bool = False) -> CargoResult:
        """Compila ed esegue un test di logica Rust (solo famiglie Rust: SVM/Wasm)."""
        if self.family not in _RUST_FAMILIES:
            raise NotImplementedError(
                f"Dinamico non disponibile per '{self.family.value}' in questo ambiente. "
                f"{self._dyn_note}"
            )
        return CargoRunner().run_lib_test(lib_rs, deps=deps, release=release,
                                          overflow_checks=overflow_checks)

    def run_dynamic_svm(self, lib_rs: str, cache_dir: str | None = None) -> CargoResult:
        """Runtime SVM reale (solana-program-test): istruzioni + account, non solo
        logica. Solo famiglia SVM. cache_dir evita di ricompilare lo stack Solana."""
        if self.family != Family.SVM:
            raise NotImplementedError("run_dynamic_svm e solo per Solana (SVM).")
        return CargoRunner().run_lib_test(
            lib_rs, deps=_SVM_DEPS, dev_deps=_SVM_DEV_DEPS,
            release=True, cache_dir=cache_dir,
        )

    def run_fork_svm(self, program_id: str, rpc_url: str, lib_rs: str,
                     cache_dir: str | None = None) -> CargoResult:
        """Fork locale: clona il bytecode del programma dalla mainnet (via RPC) e lo
        esegue in un SVM locale (litesvm) col test fornito. L'ELF clonato viene
        iniettato come `src/program.so` -> nel test: include_bytes!("program.so").
        Solo famiglia SVM."""
        if self.family != Family.SVM:
            raise NotImplementedError("run_fork_svm e solo per Solana (SVM).")
        from ..executor.svm_fork import fetch_program_elf
        elf = fetch_program_elf(program_id, rpc_url)
        return CargoRunner().run_lib_test(
            lib_rs, dev_deps=_LITESVM_DEV_DEPS, release=True,
            extra_files={"program.so": elf}, cache_dir=cache_dir,
        )

    def run_fork_svm_state(self, state_pubkeys: list[str], rpc_url: str, lib_rs: str,
                           cache_dir: str | None = None) -> CargoResult:
        """Fork di STATO: clona dalla mainnet gli account indicati (dati reali) e li
        inietta in un SVM locale. Il test include `fork_accounts.rs` e chiama
        `load_fork(&mut svm)` per avere lo stato reale in locale. Solo SVM."""
        if self.family != Family.SVM:
            raise NotImplementedError("run_fork_svm_state e solo per Solana (SVM).")
        from ..executor.svm_fork import fetch_accounts, render_fork_loader
        accounts = fetch_accounts(state_pubkeys, rpc_url)
        loader_src, files = render_fork_loader(accounts)
        files["fork_accounts.rs"] = loader_src.encode("utf-8")
        return CargoRunner().run_lib_test(
            lib_rs, dev_deps=_LITESVM_DEV_DEPS, release=True,
            extra_files=files, cache_dir=cache_dir,
        )

    def run_fork_svm_exploit(self, lib_rs: str, rpc_url: str,
                             clone_program_ids: list[str] | None = None,
                             clone_state_pubkeys: list[str] | None = None,
                             extra_dev_deps: dict[str, str] | None = None,
                             cache_dir: str | None = None) -> CargoResult:
        """Cerchio chiuso: clona insieme PROGRAMMI reali (bytecode) e ACCOUNT di stato
        reali dalla mainnet, li carica nel SVM locale e lascia che il test invii la
        transazione d'attacco e verifichi l'invariante. Il test include `fork_setup.rs`
        e chiama `load_fork(&mut svm)`. Solo SVM."""
        if self.family != Family.SVM:
            raise NotImplementedError("run_fork_svm_exploit e solo per Solana (SVM).")
        from ..executor.svm_fork import fetch_accounts, fetch_program_elf, render_fork_setup
        programs = [(pid, fetch_program_elf(pid, rpc_url)) for pid in (clone_program_ids or [])]
        accounts = fetch_accounts(clone_state_pubkeys, rpc_url) if clone_state_pubkeys else []
        setup_src, files = render_fork_setup(programs, accounts)
        files["fork_setup.rs"] = setup_src.encode("utf-8")
        dev_deps = {**_LITESVM_DEV_DEPS, **(extra_dev_deps or {})}  # builder tipizzati (es. spl-token)
        return CargoRunner().run_lib_test(
            lib_rs, dev_deps=dev_deps, release=True,
            extra_files=files, cache_dir=cache_dir,
        )
