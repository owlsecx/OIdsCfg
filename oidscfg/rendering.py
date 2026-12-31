from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, List

from .colour_design_system import C, color
from .coverage_matrix import NA, OFF, ON, PART
from .discovery import filter_findings
from .finding_model import COMPONENTS, SEVERITIES, _SEV_COLOR, sev_label
from .rule_catalog import ATTACK_NAMES
from .scoring import grade_color
from .ui_primitives import err, ok, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING (terminal)
# ═══════════════════════════════════════════════════════════════


_STATE_COLOR = {ON: C.GREEN, OFF: C.RED + C.BOLD, PART: C.ORANGE, NA: C.DIM}

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 60 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_targets(rep: Dict[str, Any]) -> None:
    section("Audited configuration")
    rows = []
    for r in rep["results"]:
        rows.append([COMPONENTS.get(r["component"], r["component"]),
                     ", ".join(r["files"][:3]) + (" …" if len(r["files"]) > 3 else ""), str(len(r["findings"]))])
    if rows:
        table(["Component", "Files", "Findings"], rows, max_col=60)
    else:
        warn("Nothing was audited.")

def render_findings(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    fs = filter_findings(rep, min_sev)
    section(f"Findings ({len(fs)} at or above {min_sev})")
    if not fs:
        ok("No findings at this threshold.")
        return
    cur = None
    for f in fs:
        if f["component"] != cur:
            cur = f["component"]
            print()
            print(color(f"  ── {COMPONENTS.get(cur, cur)} ", C.CYAN + C.BOLD))
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)}  {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"        {color('at', C.DIM)} {color(loc, C.CYAN)}")
        if f["evidence"]:
            print(f"        {color('evidence:', C.DIM)} {color(f['evidence'], C.YELLOW)}")
        if verbose:
            wrap_print(f["detail"], indent=8)
            print(f"        {color('fix:', C.GREEN)} " + color(f["fix"], C.GREEN))
            maps = []
            if f["attack"]:
                maps.append("ATT&CK " + ", ".join(f["attack"]))
            if f["d3fend"]:
                maps.append("D3FEND " + ", ".join(f["d3fend"]))
            if maps:
                print(f"        {color(' │ '.join(maps), C.DIM)}")

def render_coverage(rep: Dict[str, Any]) -> None:
    cov = rep["coverage"]
    section("Telemetry coverage matrix")
    cols = cov["columns"]
    if not cols:
        warn("No components audited.")
        return
    rows = []
    for row in cov["rows"]:
        cells = row["cells"]
        if not any(c in cells and cells[c] != NA for c in cols):
            continue
        rows.append([row["telemetry"]] + [color(cells.get(c, NA), _STATE_COLOR.get(cells.get(c, NA), C.WHITE))
                                         for c in cols])
    table(["Telemetry"] + [COMPONENTS[c] for c in cols], rows)
    if cov["blind_spots"]:
        print()
        err("Blind spots (no audited source provides this telemetry):")
        for b in cov["blind_spots"]:
            print(f"      {color('•', C.RED)} {color(b, C.WHITE)}")

def render_score(rep: Dict[str, Any]) -> None:
    sc = rep["score"]
    section("Score")
    for c, e in sc["components"].items():
        g = e["grade"]
        print(f"  │ {COMPONENTS.get(c, c):<16} {score_bar(e['score'])} {e['score']:5.1f}  "
              f"{color(f'{g:<2}', grade_color(g))}  "
              + color(f"C{e['critical']} H{e['high']} M{e['medium']} L{e['low']}", C.DIM))
    g = sc["grade"]
    print()
    print(f"  {color('Overall', C.BOLD)}          {score_bar(sc['score'])} {sc['score']:5.1f}  "
          f"{color(g, grade_color(g) + C.BOLD)}")

def render_summary(rep: Dict[str, Any]) -> None:
    counts = {s: 0 for s in SEVERITIES}
    for f in rep["findings"]:
        counts[f["severity"]] += 1
    section("Summary")
    print("  │ " + "  ".join(color(f"{s.upper()}: {counts[s]}", _SEV_COLOR[s]) for s in SEVERITIES[:5]))
    tac: Dict[str, int] = {}
    for f in rep["findings"]:
        for t in f["attack"]:
            tac[t] = tac.get(t, 0) + 1
    if tac:
        top = sorted(tac.items(), key=lambda x: -x[1])[:5]
        print("  │ " + color("Top ATT&CK exposure: ", C.DIM) +
              ", ".join(f"{t} ({ATTACK_NAMES.get(t, '?')}) ×{n}" for t, n in top))

def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    render_targets(rep)
    render_findings(rep, min_sev, verbose)
    render_coverage(rep)
    render_score(rep)
    render_summary(rep)
    print(accepted_text(rep), end="")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in rep["findings"]:
        if f["rule"] in seen or f["severity"] in ("info", "pass"):
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out
