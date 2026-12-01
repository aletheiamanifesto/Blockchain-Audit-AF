"""Report Generator: produce un report leggibile (Markdown) e strutturato (JSON)
unendo gli output di tutti gli stadi (Planner, Static, Triage, PoC, Fuzzing).

Deterministico: non chiama l'LLM. Accetta un AuditReport (duck-typing, nessun
import da pipeline per evitare cicli).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # solo per i type checker, nessun import a runtime
    from .pipeline import AuditReport

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}


def _sev(value: Any) -> str:
    return getattr(value, "value", str(value))


def build_markdown(report: "AuditReport") -> str:
    src = report.source
    findings = report.findings
    fuzz = getattr(report, "fuzz_results", []) or []
    fuzz_fail = [f for f in fuzz if f.is_counterexample]

    out: list[str] = []
    out.append(f"# Report di audit — {src.name}")
    if src.address:
        out.append(f"\n**Contratto:** `{src.address}` ({src.chain or 'n/d'})")

    # Executive summary
    out.append("\n## Sintesi")
    out.append(f"- Hint statici: **{len(report.hints)}**")
    if report.plan:
        out.append(f"- Classi pianificate: **{len(report.plan.tasks)}** "
                   f"({sum(t.needs_dynamic for t in report.plan.tasks)} con verifica dinamica)")
    out.append(f"- Ipotesi (triage): **{len(report.hypotheses)}**")
    out.append(f"- Finding **confermati da PoC**: **{len(findings)}**")
    out.append(f"- Invarianti **violate** dal fuzzing: **{len(fuzz_fail)}**")

    # Finding confermati (PoC)
    if findings:
        out.append("\n## 🔺 Finding confermati (PoC eseguibile)")
        for i, f in enumerate(sorted(findings, key=lambda x: _SEV_RANK.get(_sev(x.hypothesis.severity), 9)), 1):
            h = f.hypothesis
            em = _SEV_EMOJI.get(_sev(h.severity), "")
            out.append(f"\n### {i}. {em} {h.vuln_type} — {_sev(h.severity)}")
            if h.function:
                out.append(f"- **Funzione:** `{h.function}`" + (f" (riga {h.line})" if h.line else ""))
            if h.rationale:
                out.append(f"- **Perché:** {h.rationale}")
            out.append("- **Stato:** confermato da un PoC che rompe un'invariante di profitto/impatto.")
            snippet = (f.forge_output or "").strip().splitlines()
            tail = "\n".join(snippet[-6:]) if snippet else ""
            if tail:
                out.append(f"\n```\n{tail}\n```")

    # Fuzzing / invarianti
    if fuzz:
        out.append("\n## 🎯 Fuzzing / invarianti")
        for fr in fuzz:
            status = "VIOLATA" if fr.is_counterexample else "regge (nel budget)"
            out.append(f"\n- **{fr.invariant or 'invariante'}** — {status}")
            out.append("  ```\n  " + fr.explain().replace("\n", "\n  ") + "\n  ```")

    # Appendice: hint statici
    if report.hints:
        out.append("\n## Appendice — segnali statici")
        for h in report.hints[:40]:
            out.append(f"- [{_sev(h.severity)}] `{h.detector}` @ {h.location or '-'}")

    if not findings and not fuzz_fail:
        out.append("\n> Nessun finding confermato da esecuzione. Gli hint statici e le "
                   "ipotesi restano da verificare manualmente — assenza di prova, non prova di assenza.")

    out.append("\n---\n*Generato da Blockchain Audit AF. Uso autorizzato soltanto.*")
    return "\n".join(out)


def build_json(report: "AuditReport") -> dict:
    fuzz = getattr(report, "fuzz_results", []) or []
    return {
        "contract": report.source.name,
        "address": report.source.address,
        "chain": report.source.chain,
        "summary": {
            "static_hints": len(report.hints),
            "hypotheses": len(report.hypotheses),
            "confirmed_findings": len(report.findings),
            "invariants_violated": len([f for f in fuzz if f.is_counterexample]),
        },
        "plan": [vars(t) for t in report.plan.tasks] if report.plan else [],
        "findings": [
            {**f.hypothesis.model_dump(), "poc_code": f.poc_code} for f in report.findings
        ],
        "fuzzing": [
            {
                "invariant": f.invariant,
                "violated": f.is_counterexample,
                "reason": f.reason,
                "sequence": f.sequence,
                "runs": f.runs,
            }
            for f in fuzz
        ],
    }
