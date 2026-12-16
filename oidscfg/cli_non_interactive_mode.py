from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import json
import sys

from .identity_constants import __version__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .coverage_matrix import NA
from .demo_selftest import run_demo
from .discovery import discover, run_scan
from .exports import EXPORTERS
from .finding_model import SEVERITIES, sev_at_least
from .rendering import render_coverage, render_report, render_score
from .rule_catalog_views import explain_rule, list_rules_text
from .ui_primitives import print_header, spinner_run

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OIdsCfg --root /                              discover & audit the live host
  OIdsCfg --root /mnt/sensor-image --format sarif -o ids.sarif
  OIdsCfg --suricata /etc/suricata/suricata.yaml --rules /var/lib/suricata/rules
  OIdsCfg --snort /etc/snort/snort.lua --min-severity medium
  OIdsCfg --zeek /opt/zeek --coverage
  OIdsCfg --wazuh /var/ossec/etc/ossec.conf --fail-on high
  OIdsCfg --root / --score                      score & grade only
  OIdsCfg --list-rules | --explain SUR-030 | --demo

exit codes: 0 ok, 1 error, 2 --fail-on threshold reached, 3 demo detection missed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text)
    return 0

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="OIdsCfg", description="OIdsCfg — offline IDS/NSM/HIDS configuration auditor "
                    "(Suricata, Snort 2/3, Zeek, Wazuh/OSSEC).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("targets")
    g.add_argument("--suricata", metavar="FILE", action="append", default=[], help="suricata.yaml")
    g.add_argument("--rules", metavar="DIR", action="append", default=[], help="rules dir or .rules file")
    g.add_argument("--update", metavar="FILE", help="suricata-update update.yaml")
    g.add_argument("--snort", metavar="FILE", action="append", default=[], help="snort.conf or snort.lua")
    g.add_argument("--zeek", metavar="DIR", action="append", default=[], help="Zeek install / site dir")
    g.add_argument("--wazuh", metavar="FILE", action="append", default=[], help="ossec.conf")
    g.add_argument("--root", metavar="DIR", help="auto-discover configs under DIR (live / mounted image)")
    m = ap.add_argument_group("mode")
    m.add_argument("--scan", action="store_true", help="full report (default when targets are given)")
    m.add_argument("--coverage", action="store_true", help="print only the telemetry coverage matrix")
    m.add_argument("--score", action="store_true", help="print only score / grade")
    m.add_argument("--list-rules", action="store_true", help="list all checks")
    m.add_argument("--explain", metavar="RULE", help="explain one check")
    m.add_argument("--demo", action="store_true", help="self-test with weak + hardened labs")
    o = ap.add_argument_group("output")
    o.add_argument("--format", choices=["text", "txt", "md", "json", "csv", "sarif"], default="text")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES[:5], default=None)
    o.add_argument("--fail-on", choices=SEVERITIES[:5] + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity")
    o.add_argument("--brief", action="store_true", help="omit detail/fix text in terminal output")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    o.add_argument("--version", action="version", version=f"OIdsCfg {__version__} — {__website__}")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.no_color:
        set_no_color(True)
    if a.list_rules:
        return _emit(list_rules_text(), a.output)
    if a.explain:
        txt = explain_rule(a.explain)
        if not txt:
            print(f"[ERROR] unknown rule '{a.explain}' (see --list-rules)", file=sys.stderr)
            return 1
        return _emit(txt, a.output)
    if a.demo:
        return run_demo(verbose=True)
    min_sev = a.min_severity or CONFIG.get("min_severity", "info")
    fail_on = a.fail_on or CONFIG.get("fail_on", "none")
    targets: Dict[str, Any] = {"suricata": [], "rules": [], "snort": [], "zeek": [], "wazuh": []}
    root: Optional[Path] = None
    if a.root:
        root = Path(a.root).expanduser()
        if not root.is_dir():
            print(f"[ERROR] not a directory: {root}", file=sys.stderr)
            return 1
        targets.update(discover(root))
    def add(kind: str, vals: List[str], want_dir: bool = False) -> bool:
        for v in vals:
            p = Path(v).expanduser()
            if not p.exists() or (want_dir and not p.is_dir()):
                print(f"[ERROR] {kind}: not found: {p}", file=sys.stderr)
                return False
            targets[kind].append(p)
        return True
    if not (add("suricata", a.suricata) and add("rules", a.rules) and add("snort", a.snort)
            and add("zeek", a.zeek, True) and add("wazuh", a.wazuh)):
        return 1
    if a.rules:
        targets["_rules_explicit"] = True
    if a.update:
        up = Path(a.update).expanduser()
        if not up.is_file():
            print(f"[ERROR] update.yaml not found: {up}", file=sys.stderr)
            return 1
        targets["update"] = [up]
    if not any(targets[k] for k in ("suricata", "rules", "snort", "zeek", "wazuh")):
        if a.root:
            print("[!] nothing to audit: no Suricata/Snort/Zeek/Wazuh configuration discovered", file=sys.stderr)
            return 0
        ap.print_help()
        return 1
    tty = sys.stderr.isatty() and a.format == "text" and not a.output
    rep = run_scan(targets, root=root, progress=False) if not tty else \
        spinner_run(lambda: run_scan(targets, root=root), "auditing")
    rc = 0
    if a.format == "text" and not a.output:
        if a.coverage:
            render_coverage(rep)
        elif a.score:
            render_score(rep)
        else:
            print_header("OIdsCfg — detection stack configuration audit")
            render_report(rep, min_sev, verbose=not a.brief)
        print()
    else:
        fmt = "txt" if a.format == "text" else a.format
        if a.coverage and fmt == "txt":
            text = "\n".join(f"{r['telemetry']:<40}" + "".join(f"{r['cells'].get(c, NA):<14}"
                                                              for c in rep["coverage"]["columns"])
                             for r in rep["coverage"]["rows"]) + "\n"
        elif a.score and fmt == "txt":
            text = json.dumps(rep["score"], indent=2) + "\n"
        else:
            text = EXPORTERS[fmt][0](rep, min_sev)
        rc = _emit(text, a.output)
        if rc:
            return rc
    if fail_on != "none":
        hits = [f for f in rep["findings"] if sev_at_least(f["severity"], fail_on)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{fail_on}'", file=sys.stderr)
            rc = 2
    return rc
