"""Workspace Foundry effimero per compilare ed eseguire i PoC generati."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..config import CONFIG
from ..models import ContractSource


def _foundry_toml() -> str:
    """foundry.toml con budget di fuzz/invariant (stopping criteria) dalla config."""
    return f"""[profile.default]
src = "src"
test = "test"
out = "out"
libs = ["lib"]
optimizer = true
optimizer_runs = 200

[fuzz]
runs = {CONFIG.fuzz_runs}

[invariant]
runs = {CONFIG.invariant_runs}
depth = {CONFIG.invariant_depth}
fail_on_revert = false
"""


@dataclass
class ForgeRunResult:
    compiled: bool
    passed: bool
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()


class FoundryWorkspace:
    """Crea una cartella forge temporanea con il target e i test."""

    def __init__(self, workdir: str | Path = "workspace"):
        self.root = Path(workdir)

    def available(self) -> bool:
        return shutil.which("forge") is not None

    def setup(self, source: ContractSource) -> None:
        (self.root / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "test").mkdir(parents=True, exist_ok=True)
        (self.root / "lib").mkdir(parents=True, exist_ok=True)
        (self.root / "foundry.toml").write_text(_foundry_toml(), encoding="utf-8")

        for rel, content in source.files.items():
            fp = self.root / "src" / Path(rel).name
            fp.write_text(content, encoding="utf-8")

        # forge-std è necessario per i test; se assente, prova a installarlo
        if not (self.root / "lib" / "forge-std").exists():
            self._install_forge_std()

    def _install_forge_std(self) -> None:
        try:
            subprocess.run(
                ["forge", "install", "foundry-rs/forge-std", "--no-git"],
                cwd=self.root,
                capture_output=True,
                text=True,
                timeout=120,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[executor] impossibile installare forge-std: {exc}")

    def write_test(self, filename: str, code: str) -> None:
        (self.root / "test" / filename).write_text(code, encoding="utf-8")

    def run(self, match_test: str | None = None, match_path: str | None = None,
            fork_url: str | None = None, fork_block: str | None = None) -> ForgeRunResult:
        cmd = ["forge", "test", "-vvv"]
        if match_test:
            cmd += ["--match-test", match_test]
        if match_path:
            cmd += ["--match-path", match_path]
        if fork_url:
            cmd += ["--fork-url", fork_url]
            if fork_block:
                cmd += ["--fork-block-number", str(fork_block)]
        try:
            proc = subprocess.run(
                cmd, cwd=self.root, capture_output=True, text=True, timeout=600
            )
        except subprocess.TimeoutExpired:
            return ForgeRunResult(False, False, "", "forge test timeout")

        out, err = proc.stdout, proc.stderr
        compiled = "Compiler run failed" not in out and "Compiler run failed" not in err
        passed = proc.returncode == 0 and ("[PASS]" in out or "Suite result: ok" in out)
        return ForgeRunResult(compiled=compiled, passed=passed, stdout=out, stderr=err)
