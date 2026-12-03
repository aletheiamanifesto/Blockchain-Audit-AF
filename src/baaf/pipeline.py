"""Orchestratore: collega collector -> static -> triage -> PoC -> verifier."""
from __future__ import annotations

from dataclasses import dataclass, field

from pathlib import Path

from .agents.fuzzer import FuzzResult, run_invariant_file
from .agents.llm import LLM
from .agents.planner import AuditPlan, plan_audit
from .agents.poc import generate_poc
from .agents.triage import triage
from .executor import FoundryWorkspace
from .models import ContractSource, Finding, Hypothesis, PoCResult, StaticHint
from .static import run_patterns, run_slither, slither_available
from .verifier import verify


@dataclass
class AuditReport:
    source: ContractSource
    hints: list[StaticHint] = field(default_factory=list)
    plan: AuditPlan | None = None
    hypotheses: list[Hypothesis] = field(default_factory=list)
    poc_results: list[PoCResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    fuzz_results: list[FuzzResult] = field(default_factory=list)


def run_pipeline(
    source: ContractSource,
    static_only: bool = False,
    fork_url: str | None = None,
    workdir: str = "workspace",
    invariant_paths: list[str] | None = None,
    on_event=lambda msg: None,
) -> AuditReport:
    """Esegue la pipeline completa. `on_event` riceve messaggi di avanzamento."""
    report = AuditReport(source=source)

    # 2. analisi statica: Slither se disponibile, pattern regex sempre.
    # Su sorgente ricostruito dal bytecode (percorso B) Slither non si applica
    # (non e' Solidity compilabile): si usano solo i pattern sul testo disponibile.
    on_event("Analisi statica...")
    bytecode_mode = getattr(source, "source_kind", "verified") == "bytecode"
    hints: list[StaticHint] = []
    if bytecode_mode:
        on_event("  → sorgente ricostruito dal bytecode: salto Slither")
    elif slither_available():
        hints += run_slither(source)
        on_event(f"  → Slither: {len(hints)} hint")
    else:
        on_event("  → Slither non disponibile, uso i pattern regex")
    pattern_hints = run_patterns(source)
    hints += pattern_hints
    on_event(f"  → pattern: {len(pattern_hints)} hint")
    report.hints = hints

    # 2b. piano di audit adattivo (deterministico)
    report.plan = plan_audit(hints)
    on_event(f"Piano: {report.plan.rationale}")
    for t in report.plan.tasks:
        on_event(f"  • [{t.severity}] {t.slug}" + (" (PoC)" if t.needs_dynamic else ""))

    if static_only:
        return report

    # 3. triage LLM
    llm = LLM()
    on_event("Triage LLM: genero ipotesi...")
    report.hypotheses = triage(source, report.hints, llm=llm)
    on_event(f"  → {len(report.hypotheses)} ipotesi")

    # 4-5. PoC loop + verifica, per ogni ipotesi
    ws = FoundryWorkspace(workdir)
    if not ws.available():
        on_event("⚠ forge non disponibile: salto la generazione PoC.")
        return report
    ws.setup(source)

    for i, hyp in enumerate(report.hypotheses, 1):
        on_event(f"PoC [{i}/{len(report.hypotheses)}] {hyp.vuln_type} ({hyp.severity.value})...")
        poc = generate_poc(source, hyp, ws, llm=llm, fork_url=fork_url)
        report.poc_results.append(poc)

        finding = verify(poc)
        if finding:
            on_event(f"  ✅ CONFERMATO in {poc.attempts} tentativi")
            report.findings.append(finding)
        else:
            on_event(f"  ✗ non confermato: {poc.reject_reason}")

    # 6. Fuzzing / invarianti (harness forniti o generati dall'agente)
    if invariant_paths:
        on_event("Fuzzing: eseguo gli harness a invarianti...")
        for path in invariant_paths:
            dst = Path(ws.root) / "test" / Path(path).name
            dst.write_text(Path(path).read_text(encoding="utf-8"), encoding="utf-8")
            fr = run_invariant_file(ws, match_path=f"test/{Path(path).name}")
            report.fuzz_results.append(fr)
            on_event(f"  • {fr.invariant or Path(path).name}: "
                     + ("VIOLATA" if fr.is_counterexample else "regge"))

    return report
