"""Interfaccia a riga di comando: `baaf scan` e `baaf analyze`."""
from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .collector import fetch_source, load_local
from .config import CONFIG
from .pipeline import AuditReport, run_pipeline

app = typer.Typer(add_completion=False, help="Blockchain Audit AF — audit agentico di smart contract.")
console = Console()


def _event(msg: str) -> None:
    console.print(msg)


def _render(report: AuditReport) -> None:
    if report.hints:
        t = Table(title="Hint statici (Slither)")
        t.add_column("severità"); t.add_column("detector"); t.add_column("dove")
        for h in report.hints:
            t.add_row(h.severity.value, h.detector, h.location or "-")
        console.print(t)

    if report.plan and report.plan.tasks:
        t = Table(title="Piano di audit (Planner)")
        t.add_column("severità"); t.add_column("classe"); t.add_column("vulnerabilità"); t.add_column("PoC?")
        for task in report.plan.tasks:
            t.add_row(task.severity, task.vuln_class, task.slug, "sì" if task.needs_dynamic else "—")
        console.print(t)

    if report.hypotheses:
        t = Table(title="Ipotesi (LLM)")
        t.add_column("severità"); t.add_column("tipo"); t.add_column("funzione")
        for h in report.hypotheses:
            t.add_row(h.severity.value, h.vuln_type, h.function or "-")
        console.print(t)

    if report.findings:
        console.print(f"\n[bold green]✅ {len(report.findings)} finding CONFERMATI[/]")
        for f in report.findings:
            console.print(f"\n[bold]{f.hypothesis.vuln_type}[/] "
                          f"({f.hypothesis.severity.value}) — {f.hypothesis.function}")
            console.print(f.hypothesis.rationale)
    elif report.hypotheses:
        console.print("\n[yellow]Nessun finding confermato da un PoC eseguibile.[/]")


def _save(report: AuditReport, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    data = {
        "contract": report.source.name,
        "address": report.source.address,
        "hints": [h.model_dump() for h in report.hints],
        "plan": [vars(t) for t in report.plan.tasks] if report.plan else [],
        "hypotheses": [h.model_dump() for h in report.hypotheses],
        "findings": [
            {**f.hypothesis.model_dump(), "poc_code": f.poc_code} for f in report.findings
        ],
    }
    (out / f"{report.source.name}.json").write_text(
        json.dumps(data, indent=2, default=str), encoding="utf-8"
    )
    for i, f in enumerate(report.findings, 1):
        (out / f"{report.source.name}_poc_{i}.t.sol").write_text(f.poc_code, encoding="utf-8")
    console.print(f"\n[dim]Report salvato in {out}/[/]")


@app.command()
def scan(
    path: str = typer.Argument(..., help="File o cartella .sol da analizzare."),
    static_only: bool = typer.Option(False, "--static-only", help="Solo Slither, niente LLM/PoC."),
    out: str = typer.Option("reports", help="Cartella di output del report."),
):
    """Analizza un contratto Solidity locale."""
    source = load_local(path)
    console.rule(f"[bold]scan {source.name}")
    report = run_pipeline(source, static_only=static_only, on_event=_event)
    _render(report)
    _save(report, Path(out))


@app.command()
def analyze(
    address: str = typer.Argument(..., help="Indirizzo del contratto verificato."),
    chain: str = typer.Option("mainnet", help="mainnet | sepolia"),
    static_only: bool = typer.Option(False, "--static-only"),
    fork: bool = typer.Option(True, help="Usa fork testing sulla chain (consigliato)."),
    out: str = typer.Option("reports"),
):
    """Scarica un contratto verificato on-chain e lo analizza."""
    source = fetch_source(address, chain)
    console.rule(f"[bold]analyze {source.name} @ {address}")
    fork_url = CONFIG.rpc_url(chain) if fork else None
    if fork and not fork_url:
        console.print(f"[yellow]RPC per {chain} non configurato: niente fork testing.[/]")
        fork_url = None
    report = run_pipeline(source, static_only=static_only, fork_url=fork_url, on_event=_event)
    _render(report)
    _save(report, Path(out))


if __name__ == "__main__":
    app()
