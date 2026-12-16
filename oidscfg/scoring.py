from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


def letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def compute_score(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    comps: Dict[str, Dict[str, Any]] = {}
    for r in results:
        c = r["component"]
        ent = comps.setdefault(c, {"penalty": 0, "critical": 0, "high": 0, "medium": 0, "low": 0,
                                   "info": 0, "files": 0})
        ent["files"] += len(r.get("files", []))
        seen_rules: Dict[str, int] = {}
        for f in r["findings"]:
            ent[f["severity"]] = ent.get(f["severity"], 0) + 1
            # diminishing returns for repeated hits of the same rule
            k = seen_rules.get(f["rule"], 0)
            seen_rules[f["rule"]] = k + 1
            ent["penalty"] += _SEV_PENALTY[f["severity"]] / (1 + k)
    out: Dict[str, Any] = {"components": {}}
    vals: List[float] = []
    for c, e in comps.items():
        sc = max(0.0, 100.0 - e["penalty"])
        if e["critical"]:
            sc = min(sc, 49.0)
        elif e["high"] >= 3:
            sc = min(sc, 69.0)
        out["components"][c] = {"score": round(sc, 1), "grade": letter(sc),
                                **{k: e[k] for k in ("critical", "high", "medium", "low", "info", "files")}}
        vals.append(sc)
    overall = sum(vals) / len(vals) if vals else 100.0
    if any(e["critical"] for e in comps.values()):
        overall = min(overall, 59.0)
    out["score"] = round(overall, 1)
    out["grade"] = letter(overall)
    return out
