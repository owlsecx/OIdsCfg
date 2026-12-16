from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import fnmatch
import os
import sys

from .identity_constants import __version__
from .config import CONFIG
from .coverage_matrix import coverage_matrix
from .finding_model import sev_at_least, sev_rank
from .scoring import compute_score
from .signature_analyser import analyze_rules
from .snort import analyze_snort
from .suricata import analyze_suricata
from .ui_primitives import progress_bar, stamp
from .wazuh import analyze_wazuh
from .zeek import ZEEK_FILES, analyze_zeek, find_zeek_files

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


_SKIP_DIRS = {"proc", "sys", "dev", "run", ".git", "node_modules", "__pycache__", "snap"}

def discover(root: Path, max_depth: Optional[int] = None) -> Dict[str, List[Path]]:
    """Walk a root (live system or mounted image) for IDS/NSM/HIDS configs."""
    max_depth = max_depth or int(CONFIG.get("max_depth", 10))
    found: Dict[str, List[Path]] = {"suricata": [], "update_found": [], "snort": [], "zeek": [],
                                    "wazuh": [], "rules": []}
    base_depth = len(root.parts)
    zeek_dirs: List[Path] = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        depth = len(dp.parts) - base_depth
        dirnames[:] = [d for d in dirnames if not (depth == 0 and d in _SKIP_DIRS) and d not in
                       ("__pycache__", ".git", "node_modules")]
        if depth >= max_depth:
            dirnames[:] = []
        for fn in filenames:
            count += 1
            if count > 400000:
                return found
            p = dp / fn
            if fn == "suricata.yaml" or fnmatch.fnmatch(fn, "suricata*.yaml") and "update" not in fn:
                found["suricata"].append(p)
            elif fn == "update.yaml" and "suricata" in str(dp).lower():
                found["update_found"].append(p)
            elif fn in ("snort.conf", "snort.lua"):
                found["snort"].append(p)
            elif fn in ("local.zeek", "local.bro"):
                zeek_dirs.append(dp)
            elif fn in ("ossec.conf",):
                found["wazuh"].append(p)
        if any(f.endswith(".rules") for f in filenames) and "snort" not in str(dp).lower():
            found["rules"].append(dp)
    found["zeek"] = zeek_dirs
    return found

def zeek_files_for(site_dir: Path, root: Optional[Path]) -> Dict[str, Path]:
    """Gather Zeek files for a site dir, also checking the conventional etc/ siblings."""
    files = find_zeek_files(site_dir, depth=2)
    cands: List[Path] = []
    p = site_dir
    for _ in range(4):
        p = p.parent
        cands.append(p / "etc")
        cands.append(p)
    if root:
        cands += [root / "opt/zeek/etc", root / "usr/local/zeek/etc", root / "etc/zeek",
                  root / "usr/local/etc", root / "etc"]
    for c in cands:
        for k in ("node", "networks", "zeekctl"):
            if k in files:
                continue
            for n in ZEEK_FILES[k]:
                if (c / n).is_file():
                    files[k] = c / n
                    break
    return files

def run_scan(targets: Dict[str, Any], root: Optional[Path] = None, progress: bool = False) -> Dict[str, Any]:
    """targets keys: suricata (Path), rules (Path), snort (Path), zeek (Path dir), wazuh (Path)."""
    results: List[Dict[str, Any]] = []
    jobs: List[Tuple[str, Any]] = []
    for p in targets.get("suricata", []):
        jobs.append(("suricata", p))
    for p in targets.get("snort", []):
        jobs.append(("snort", p))
    for p in targets.get("zeek", []):
        jobs.append(("zeek", p))
    for p in targets.get("wazuh", []):
        jobs.append(("wazuh", p))
    rules_dirs: List[Path] = list(targets.get("rules", []))
    explicit_rules = bool(targets.get("_rules_explicit"))
    covered: List[str] = []
    total = len(jobs) + (1 if rules_dirs else 0)
    for n, (kind, p) in enumerate(jobs, 1):
        if progress and sys.stdout.isatty():
            sys.stdout.write("\r" + progress_bar(n - 1, total, label=f"{kind}: {Path(p).name}") + " " * 10)
            sys.stdout.flush()
        if kind == "suricata":
            upd = targets.get("update")
            rd = rules_dirs[0] if (rules_dirs and explicit_rules) else None
            res = analyze_suricata(p, rd, root, upd[0] if upd else None)
            if res.get("rules"):
                results.append(res["rules"])
                if rd:
                    covered.append(str(rd.resolve()))
                for rp in res["facts"].get("rule_paths", []):
                    covered.append(str(Path(rp).resolve().parent))
            results.append(res)
        elif kind == "snort":
            results.append(analyze_snort(p, root))
        elif kind == "zeek":
            pp = Path(p)
            files = zeek_files_for(pp if pp.is_dir() else pp.parent, root)
            results.append(analyze_zeek(files, root))
        elif kind == "wazuh":
            results.append(analyze_wazuh(p, root))
    rest = [d for d in rules_dirs if str(d.resolve()) not in covered]
    if rest:
        ths = [d / "threshold.config" for d in rest if (d / "threshold.config").is_file()]
        results.append(analyze_rules(rest, root, ths))
    if progress and sys.stdout.isatty():
        sys.stdout.write("\r" + progress_bar(total, total, label="done") + " " * 30 + "\n")
    return build_report(results, root)

def build_report(results: List[Dict[str, Any]], root: Optional[Path] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for r in results:
        for f in r["findings"]:
            findings.append(f)
    findings.sort(key=lambda f: (sev_rank(f["severity"]), f["component"], f["rule"], f["file"], f["line"]))
    rep = {"tool": "OIdsCfg", "version": __version__, "generated": stamp(), "root": str(root) if root else "",
        "results": [{k: v for k, v in r.items() if k != "rules"} for r in results], "findings": findings,}
    rep["coverage"] = coverage_matrix(results)
    rep["score"] = compute_score(results)
    return rep

def filter_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]
