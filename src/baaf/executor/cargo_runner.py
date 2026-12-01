"""Runner dinamico per codice Rust (Solana/NEAR): compila ed esegue test con cargo.

È il livello dinamico non-EVM realizzabile con la sola toolchain gia presente
(cargo + crates.io), senza GitHub ne platform-tools. NON è l'intero runtime SVM
(che richiede un programma compilato in BPF e strumenti pesanti): esegue la LOGICA
del programma in Rust e ne prova i bug (aritmetica/overflow, invarianti, logica),
compreso l'overflow silenzioso in build release come sulla mainnet.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CargoResult:
    compiled: bool
    passed: bool
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()


class CargoRunner:
    """Crea un progetto cargo effimero, compila ed esegue i test."""

    def available(self) -> bool:
        return shutil.which("cargo") is not None

    def run_lib_test(self, lib_rs: str, deps: dict[str, str] | None = None,
                     dev_deps: dict[str, str] | None = None,
                     release: bool = True, overflow_checks: bool = False,
                     cache_dir: str | Path | None = None,
                     extra_files: dict[str, bytes] | None = None,
                     timeout: int = 1800) -> CargoResult:
        """lib_rs: sorgente Rust con un modulo #[cfg(test)]. release=True riproduce
        il comportamento mainnet (overflow silenzioso) salvo overflow_checks=True.

        cache_dir: CARGO_TARGET_DIR persistente -> le dipendenze pesanti (es. lo
        stack Solana) si compilano una volta sola e le run successive durano secondi.
        dev_deps: dipendenze solo-test (es. solana-program-test, tokio).
        """
        deps = deps or {}
        dev_deps = dev_deps or {}

        def _lines(d: dict[str, str]) -> str:
            return "\n".join(
                (f"{k} = {v}" if v.strip().startswith("{") else f'{k} = "{v}"')
                for k, v in d.items()
            )

        oc = "true" if overflow_checks else "false"
        cargo_toml = (
            "[package]\nname = \"baaf_dyn\"\nversion = \"0.0.0\"\nedition = \"2021\"\n"
            f"\n[dependencies]\n{_lines(deps)}\n"
            f"\n[dev-dependencies]\n{_lines(dev_deps)}\n"
            f"\n[profile.release]\noverflow-checks = {oc}\n"
        )
        env = os.environ.copy()
        if cache_dir:
            Path(cache_dir).mkdir(parents=True, exist_ok=True)
            env["CARGO_TARGET_DIR"] = str(cache_dir)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
            (root / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")
            for name, blob in (extra_files or {}).items():
                (root / "src" / name).write_bytes(blob)
            cmd = ["cargo", "test"]
            if release:
                cmd.append("--release")
            try:
                proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True,
                                      timeout=timeout, env=env)
            except subprocess.TimeoutExpired:
                return CargoResult(False, False, "", "cargo test timeout")
            out, err = proc.stdout, proc.stderr
            blob = out + err
            compiled = "error[" not in blob and "could not compile" not in blob
            passed = proc.returncode == 0 and "test result: ok" in out
            return CargoResult(compiled=compiled, passed=passed, stdout=out, stderr=err)
