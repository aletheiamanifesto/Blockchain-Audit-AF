"""Rigenera il golden del report (tests/fixtures/report_baseline.json).

Usalo SOLO quando un cambiamento del report e' voluto: rigenera, poi rivedi il diff
prima di committare. `python -m scripts.gen_baseline`.
"""

from __future__ import annotations

from tests.baseline import BASELINE_PATH, build_report, canonical


def main() -> int:
    out = canonical(build_report())
    BASELINE_PATH.write_text(out)
    n = out.count('"finding_id"')
    print(f"scritto {BASELINE_PATH} ({n} finding)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
