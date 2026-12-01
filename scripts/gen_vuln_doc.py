"""Genera docs/VULNERABILITIES.md dal catalogo JSON. Eseguire dopo ogni modifica
al catalogo: python scripts/gen_vuln_doc.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from baaf.knowledge import catalog  # noqa: E402

CLASS_LABEL = {
    "static": "🔍 Statiche (rilevabili leggendo il codice)",
    "dynamic": "⚡ Dinamiche (richiedono esecuzione, stato, economia)",
    "blockchain": "⛓️ A livello blockchain / infrastruttura",
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}

rows = catalog()
out = ["# Catalogo delle vulnerabilità\n",
       "Generato da `src/baaf/knowledge/catalog.json` via `scripts/gen_vuln_doc.py`. "
       "Non modificare a mano: modifica il JSON e rigenera.\n",
       f"**Totale: {len(rows)} voci.** Classi: static (codice), dynamic (runtime/economia), "
       "blockchain (infrastruttura).\n"]

for cls in ("static", "dynamic", "blockchain"):
    items = sorted((e for e in rows if e.vuln_class == cls),
                   key=lambda e: SEV_ORDER.get(e.severity, 9))
    out.append(f"\n## {CLASS_LABEL[cls]} ({len(items)})\n")
    for e in items:
        swc = f" · {e.swc}" if e.swc else ""
        out.append(f"### {SEV_EMOJI.get(e.severity,'')} {e.title} "
                   f"(`{e.slug}`{swc})")
        out.append(f"- **Severità:** {e.severity}")
        if e.static_signals:
            out.append(f"- **Segnali statici:** {'; '.join(e.static_signals)}")
        if e.slither_detectors:
            out.append(f"- **Detector Slither:** {', '.join(e.slither_detectors)}")
        if e.dynamic_check:
            out.append(f"- **Verifica dinamica:** {e.dynamic_check}")
        if e.poc_strategy:
            out.append(f"- **Strategia PoC:** {e.poc_strategy}")
        if e.remediation:
            out.append(f"- **Correzione:** {e.remediation}")
        if e.example:
            out.append(f"- **Esempio:** `{e.example}`")
        out.append("")

Path("docs/VULNERABILITIES.md").write_text("\n".join(out), encoding="utf-8")
print(f"Scritto docs/VULNERABILITIES.md ({len(rows)} voci)")
