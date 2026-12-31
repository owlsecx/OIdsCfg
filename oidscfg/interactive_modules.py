from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, save_config
from .demo_selftest import run_demo
from .discovery import discover, run_scan
from .exports import EXPORTERS, _safe_name
from .file_helpers import rel
from .finding_model import COMPONENTS, SEVERITIES, sev_label
from .rendering import render_coverage, render_report, render_score, render_summary, top_actions
from .rule_catalog import RULES
from .rule_catalog_views import explain_rule
from .save_clipboard import offer_clipboard, offer_save
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _ask_path(prompt: str, want_dir: bool = False, default: str = "") -> Optional[Path]:
    raw = ask(prompt, default).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if want_dir and not p.is_dir():
        err(f"Not a directory: {p}")
        return None
    if not want_dir and not p.exists():
        err(f"Not found: {p}")
        return None
    if not want_dir and why_unknown(p):
        err(f"Not graded: {p} ({why_unknown(p)})")
        return None
    return p

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _show(rep: Dict[str, Any]) -> None:
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), verbose=True)
    acts = top_actions(rep)
    if acts:
        section("Top remediation actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.GREEN)} {color(f['rule'], C.MAGENTA)} {f['title']}")
            print(f"     {color(f['fix'], C.DIM)}")
    offer_export(rep)

def offer_export(rep: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not rep or not rep.get("results"):
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        key = keys[int(fmt) - 1]
    except (ValueError, IndexError):
        key = "txt"
    fn, ext = EXPORTERS[key]
    data = fn(rep, CONFIG.get("min_severity", "info"))
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oidscfg-{_safe_name(label or rep['results'][0]['component'])}-{ts}"
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)

def module_full_scan() -> None:
    print_header("Full Stack Audit — auto-discover under a root")
    hint("Use / for the live host, or the mount point of an image / config backup.")
    root = _ask_path("Root directory", want_dir=True, default="/")
    if not root:
        return
    found = spinner_run(lambda: discover(root), "discovering")
    section("Discovered")
    for k in ("suricata", "rules", "snort", "zeek", "wazuh"):
        items = found.get(k, [])
        print(f"  │ {COMPONENTS[k]:<16} {color(str(len(items)), C.CYAN)}  "
              + color(", ".join(rel(x, root) for x in items[:4]) + (" …" if len(items) > 4 else ""), C.DIM))
    if not any(found.get(k) for k in ("suricata", "rules", "snort", "zeek", "wazuh")):
        warn("No IDS/NSM/HIDS configuration found.")
        return
    rep = run_scan(found, root=root, progress=True)
    _show(rep)

def module_suricata() -> None:
    print_header("Suricata Audit — suricata.yaml (+ rules, update.yaml)")
    p = _ask_path("Path to suricata.yaml", default="/etc/suricata/suricata.yaml")
    if not p:
        return
    rd_raw = ask("Rules directory (blank = from default-rule-path)", "")
    targets: Dict[str, Any] = {"suricata": [p]}
    if rd_raw:
        rd = Path(rd_raw).expanduser()
        if rd.is_dir():
            targets["rules"] = [rd]
            targets["_rules_explicit"] = True
        else:
            warn(f"Ignoring missing rules dir {rd}")
    rep = spinner_run(lambda: run_scan(targets), "auditing")
    _show(rep)

def module_rules() -> None:
    print_header("Rule-Set Sanity — .rules files")
    p = _ask_path("Rules directory or file", default="/var/lib/suricata/rules")
    if not p:
        return
    rep = spinner_run(lambda: run_scan({"rules": [p]}), "parsing signatures")
    for r in (x for x in rep["results"] if x["component"] == "rules"):
        section("Rule statistics")
        table(["Metric", "Value"], [[k.replace("_", " "), str(v)] for k, v in r["facts"].items()])
    _show(rep)

def module_snort() -> None:
    print_header("Snort Audit — snort.conf (2.x) / snort.lua (3.x)")
    p = _ask_path("Path to snort.conf or snort.lua", default="/etc/snort/snort.conf")
    if not p:
        return
    _show(spinner_run(lambda: run_scan({"snort": [p]}), "auditing"))

def module_zeek() -> None:
    print_header("Zeek Audit — local.zeek / node.cfg / networks.cfg / zeekctl.cfg")
    p = _ask_path("Zeek install or site directory", want_dir=True, default="/opt/zeek")
    if not p:
        return
    _show(spinner_run(lambda: run_scan({"zeek": [p]}), "auditing"))

def module_wazuh() -> None:
    print_header("Wazuh / OSSEC Audit — ossec.conf")
    p = _ask_path("Path to ossec.conf", default="/var/ossec/etc/ossec.conf")
    if not p:
        return
    _show(spinner_run(lambda: run_scan({"wazuh": [p]}), "auditing"))

def _need_last() -> Optional[Dict[str, Any]]:
    rep = _LAST.get("report")
    if not rep:
        warn("No audit in this session yet — run an audit first (options 1–6).")
    return rep

def module_coverage() -> None:
    print_header("Telemetry Coverage Matrix (last audit)")
    rep = _need_last()
    if rep:
        render_coverage(rep)

def module_score() -> None:
    print_header("Score & Grade (last audit)")
    rep = _need_last()
    if rep:
        render_score(rep)
        render_summary(rep)

def module_catalog() -> None:
    print_header(f"Rule Catalog ({len(RULES)} checks)")
    comp = ask("Filter component (suricata/rules/snort/zeek/wazuh, blank = all)", "").lower()
    rows = []
    for rid, r in RULES.items():
        if comp and r["component"] != comp:
            continue
        rows.append([color(rid, C.MAGENTA), sev_label(r["severity"]), r["component"], r["title"]])
    table(["ID", "Severity", "Component", "Title"], rows, max_col=58)

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. SUR-030)", "").upper()
    txt = explain_rule(rid)
    if not txt:
        err(f"Unknown rule '{rid}'.")
        return
    print()
    for ln in txt.splitlines():
        print("  " + ln)

def module_demo() -> None:
    print_header("Self-test Demo")
    rc = run_demo(verbose=True)
    if rc == 0:
        ok("Demo passed.")
    else:
        err(f"Demo failed (exit code {rc}).")

def module_export() -> None:
    print_header("Export Last Report")
    rep = _need_last()
    if rep:
        offer_export(rep)

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OIdsCfg; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oidscfg-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    rows = [[k, str(v)] for k, v in CONFIG.items()]
    table(["Key", "Value"], rows)
    print()
    key = ask("Key to change (blank = back)", "")
    if not key:
        return
    if key not in CONFIG:
        err(f"Unknown key '{key}'.")
        return
    cur = CONFIG[key]
    raw = ask(f"New value for {key}", str(cur))
    try:
        nv: Any = (raw.lower() in ("1", "y", "yes", "true", "on")) if isinstance(cur, bool) else type(cur)(raw)
    except ValueError:
        err("Invalid value."); return
    if (key == "min_severity" and nv not in SEVERITIES) or (key == "fail_on" and nv not in SEVERITIES + ["none"]):
        err(f"Must be one of {SEVERITIES} (fail_on also accepts 'none')."); return
    CONFIG[key] = nv
    if save_config(CONFIG):
        ok(f"Saved {key} = {nv!r} → {_CONFIG_FILE}")

def module_about() -> None:
    print_header("About OIdsCfg")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Checks  : {len(RULES)}")
    print()
    section("Checks per component")
    for c, name in COMPONENTS.items():
        n = sum(1 for r in RULES.values() if r["component"] == c)
        print(f"  │ {name:<16} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Strictly read-only: configs are parsed offline; no daemon is contacted or modified.")
    hint("Scoring: critical −25, high −12, medium −5, low −2 (repeats diminish); a critical caps at 49.")
    hint("Use --root on a mounted disk image to audit an offline sensor.")
