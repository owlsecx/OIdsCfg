from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
from typing import Any, Dict, List, Tuple
import csv
import io
import json
import re
import textwrap

from .identity_constants import __version__, __website__
from .coverage_matrix import NA
from .discovery import filter_findings
from .finding_model import COMPONENTS, _SARIF_LEVEL
from .rule_catalog import RULES

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    o: List[str] = []
    o.append("=" * 72)
    o.append(f"OIdsCfg {__version__} — IDS/NSM/HIDS configuration audit")
    o.append(f"Generated: {rep['generated']}   Root: {rep['root'] or '-'}")
    o.append(f"Overall: {rep['score']['score']} / 100  grade {rep['score']['grade']}")
    o.append("=" * 72)
    o.append("")
    o.append("AUDITED")
    for r in rep["results"]:
        o.append(f"  {COMPONENTS.get(r['component'], r['component']):<16} {', '.join(r['files'])}")
    o.append("")
    o.append("COMPONENT SCORES")
    for c, e in rep["score"]["components"].items():
        o.append(f"  {COMPONENTS.get(c, c):<16} {e['score']:5.1f}  {e['grade']:<2}  "
                 f"C{e['critical']} H{e['high']} M{e['medium']} L{e['low']} I{e['info']}")
    o.append("")
    fs = filter_findings(rep, min_sev)
    o.append(f"FINDINGS ({len(fs)})")
    for f in fs:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        o.append(f"  [{f['severity'].upper():<8}] {f['rule']}  {f['title']}")
        o.append(f"      at       : {loc}")
        if f["evidence"]:
            o.append(f"      evidence : {f['evidence']}")
        for ln in textwrap.wrap(f["detail"], 64):
            o.append(f"      {ln}")
        o.append(f"      fix      : {f['fix']}")
        if f["attack"] or f["d3fend"]:
            o.append(f"      mapping  : ATT&CK {','.join(f['attack']) or '-'} | D3FEND {','.join(f['d3fend']) or '-'}")
        o.append("")
    o.append("COVERAGE MATRIX")
    cols = rep["coverage"]["columns"]
    o.append("  " + f"{'Telemetry':<40}" + "".join(f"{COMPONENTS[c][:12]:<14}" for c in cols))
    for row in rep["coverage"]["rows"]:
        if not any(row["cells"].get(c, NA) != NA for c in cols):
            continue
        o.append("  " + f"{row['telemetry']:<40}" + "".join(f"{row['cells'].get(c, NA):<14}" for c in cols))
    if rep["coverage"]["blind_spots"]:
        o.append("")
        o.append("BLIND SPOTS: " + "; ".join(rep["coverage"]["blind_spots"]))
    o.append("")
    o.append(f"— {__website__}")
    return "\n".join(o) + "\n" + accepted_text(rep)

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    o: List[str] = []
    sc = rep["score"]
    o.append("# OIdsCfg — Detection Stack Configuration Audit")
    o.append("")
    o.append(f"*Generated {rep['generated']} by OIdsCfg {__version__} ({__website__})*")
    o.append("")
    o.append(f"**Overall score:** {sc['score']} / 100 — **grade {sc['grade']}**")
    o.append("")
    o.append("## Components")
    o.append("")
    o.append("| Component | Score | Grade | Critical | High | Medium | Low |")
    o.append("|---|---:|:---:|---:|---:|---:|---:|")
    for c, e in sc["components"].items():
        o.append(f"| {COMPONENTS.get(c, c)} | {e['score']} | {e['grade']} | {e['critical']} | "
                 f"{e['high']} | {e['medium']} | {e['low']} |")
    o.append("")
    o.append("## Coverage matrix")
    o.append("")
    cols = rep["coverage"]["columns"]
    o.append("| Telemetry | " + " | ".join(COMPONENTS[c] for c in cols) + " |")
    o.append("|---|" + "|".join(":---:" for _ in cols) + "|")
    for row in rep["coverage"]["rows"]:
        if not any(row["cells"].get(c, NA) != NA for c in cols):
            continue
        o.append(f"| {row['telemetry']} | " + " | ".join(row["cells"].get(c, NA) for c in cols) + " |")
    if rep["coverage"]["blind_spots"]:
        o.append("")
        o.append("**Blind spots:** " + ", ".join(rep["coverage"]["blind_spots"]))
    o.append("")
    fs = filter_findings(rep, min_sev)
    o.append(f"## Findings ({len(fs)})")
    o.append("")
    o.append("| Severity | Rule | Title | Location | Evidence | Fix | ATT&CK / D3FEND |")
    o.append("|---|---|---|---|---|---|---|")
    for f in fs:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        maps = ", ".join(f["attack"] + f["d3fend"])
        o.append(f"| {f['severity'].upper()} | {f['rule']} | {_md_escape(f['title'])} | `{_md_escape(loc)}` | "
                 f"{_md_escape(f['evidence'])} | {_md_escape(f['fix'])} | {maps} |")
    o.append("")
    return "\n".join(o) + "\n" + accepted_text(rep, "md")

def report_to_json(rep: Dict[str, Any], min_sev: str = "info") -> str:
    data = dict(rep)
    data["findings"] = filter_findings(rep, min_sev)
    return json.dumps(data, indent=2, default=str) + "\n"

def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "component", "title", "file", "line", "evidence",
                "attack", "d3fend", "telemetry", "fix"])
    for f in filter_findings(rep, min_sev):
        w.writerow([f["severity"], f["rule"], f["component"], f["title"], f["file"], f["line"],
                    f["evidence"], ";".join(f["attack"]), ";".join(f["d3fend"]), f["telemetry"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep, min_sev)
    used = sorted({f["rule"] for f in fs})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({"id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title()),
            "shortDescription": {"text": r["title"]}, "fullDescription": {"text": r["detail"]},
            "help": {"text": r["fix"], "markdown": f"**Fix:** {r['fix']}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": ["security", "ids", r["component"]] + r["attack"] + r["d3fend"],
                           "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                 "low": "3.0", "info": "1.0"}.get(r["severity"], "1.0")},})
    results = []
    for f in fs:
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["file"] or "unknown"}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["rule"], "ruleIndex": used.index(f["rule"]), "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f['evidence']}" if f["evidence"] else f["title"]},
            "locations": [loc], "properties": {"severity": f["severity"], "component": f["component"]},})
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "OIdsCfg", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "results": results, "properties": {"score": rep["score"]["score"], "grade": rep["score"]["grade"]},}],}
    return json.dumps(sarif, indent=2) + "\n"

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:40] or "audit"
