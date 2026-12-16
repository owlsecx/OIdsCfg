from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .config import CONFIG
from .file_helpers import file_age_days, read_text, rel
from .rule_catalog import finding

# ═══════════════════════════════════════════════════════════════
# SIGNATURE (RULE FILE) ANALYSER — Suricata / Snort syntax
# ═══════════════════════════════════════════════════════════════


_RULE_ACTIONS = ("alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth",
                 "pass", "sdrop", "log", "block", "react", "rewrite")
_RULE_HEAD_RE = re.compile(r"^\s*(?P<dis>#+\s*)?(?P<action>" + "|".join(_RULE_ACTIONS) + r")\s+"
    r"(?P<proto>[a-z0-9\-_.]+)\s+(?P<head>.*?)\((?P<opts>.*)\)\s*$", re.I)
_OPT_RE = re.compile(r'(\w[\w\-.]*)\s*(?::\s*((?:[^;\\]|\\.)*))?;')

CRITICAL_CLASSTYPES = {"attempted-admin", "successful-admin", "attempted-user", "successful-user",
    "trojan-activity", "web-application-attack", "shellcode-detect", "command-and-control",
    "exploit-kit", "domain-c2", "targeted-activity", "credential-theft", "coin-mining",
    "successful-recon-largescale", "denial-of-service",}
CRITICAL_MSG_RE = re.compile(r"\b(EXPLOIT|MALWARE|TROJAN|CnC|C2|RANSOMWARE|WEB_?SHELL|BACKDOOR|ATTACK_RESPONSE|"
    r"CVE-\d{4}-\d+|SHELLCODE|EXPLOIT_KIT|WORM|BOTNET|COINMINER)\b", re.I)

def parse_rule_options(opts: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for m in _OPT_RE.finditer(opts + (";" if not opts.rstrip().endswith(";") else "")):
        out.setdefault(m.group(1).lower(), []).append((m.group(2) or "").strip())
    return out

def parse_rule_line(line: str) -> Optional[Dict[str, Any]]:
    m = _RULE_HEAD_RE.match(line)
    if not m:
        return None
    opts = parse_rule_options(m.group("opts"))
    msg = opts.get("msg", [""])[0].strip('"')
    sid_s = opts.get("sid", [""])[0]
    gid_s = opts.get("gid", ["1"])[0]
    try:
        sid: Optional[int] = int(sid_s)
    except ValueError:
        sid = None
    try:
        gid = int(gid_s)
    except ValueError:
        gid = 1
    return {"disabled": bool(m.group("dis")), "action": m.group("action").lower(),
        "proto": m.group("proto").lower(), "head": m.group("head").strip(), "msg": msg, "sid": sid, "gid": gid,
        "rev": opts.get("rev", [None])[0], "classtype": (opts.get("classtype", [""])[0] or "").lower(),
        "has_content": "content" in opts or "pcre" in opts,}

def iter_rule_lines(text: str) -> List[Tuple[int, str]]:
    """Yield (line_no, joined_line) handling backslash continuations."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        if not buf:
            start = n
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def is_critical_rule(r: Dict[str, Any]) -> bool:
    return r["classtype"] in CRITICAL_CLASSTYPES or bool(CRITICAL_MSG_RE.search(r["msg"] or ""))

def _broad_pass(r: Dict[str, Any]) -> bool:
    if r["action"] != "pass" or r["has_content"]:
        return False
    toks = r["head"].replace("->", " -> ").replace("<>", " <> ").split()
    if len(toks) < 5:
        return False
    src, sport, dst, dport = toks[0], toks[1], toks[3], toks[4]
    anyish = lambda x: x.lower() in ("any", "$external_net", "$home_net", "[any]")
    return anyish(src) and anyish(dst) and sport.lower() == "any" and dport.lower() == "any"

def collect_rule_files(paths: List[Path], max_files: int = 0) -> List[Path]:
    max_files = max_files or int(CONFIG.get("max_files", 5000))
    out: List[Path] = []
    seen = set()
    for p in paths:
        if p.is_file():
            cand = [p]
        elif p.is_dir():
            cand = sorted(x for x in p.rglob("*.rules") if x.is_file())
        else:
            cand = []
        for c in cand:
            k = str(c.resolve())
            if k not in seen:
                seen.add(k)
                out.append(c)
            if len(out) >= max_files:
                return out
    return out

def analyze_rules(paths: List[Path], root: Optional[Path] = None,
                  threshold_files: Optional[List[Path]] = None) -> Dict[str, Any]:
    """Sanity-check signature files (duplicate sids, missing metadata, disabled critical rules)."""
    files = collect_rule_files(paths)
    findings: List[Dict[str, Any]] = []
    stats = {"files": len(files), "total": 0, "enabled": 0, "disabled": 0,
             "drop": 0, "pass": 0, "critical_disabled": 0, "no_classtype": 0,
             "no_rev": 0, "no_sid": 0, "no_msg": 0, "duplicates": 0}
    sids: Dict[Tuple[int, int], Tuple[str, int, str]] = {}
    crit_examples: List[str] = []
    noclass_ex: List[str] = []
    norev_ex: List[str] = []
    nomsg_ex: List[str] = []
    oldest: Optional[float] = None
    stale_files: List[str] = []
    stale_days = float(CONFIG.get("stale_days", 30))
    for f in files:
        text = read_text(f)
        if text is None:
            continue
        age = file_age_days(f)
        if age is not None:
            oldest = age if oldest is None else max(oldest, age)
            if age > stale_days:
                stale_files.append(rel(f, root))
        fname = rel(f, root)
        for ln, line in iter_rule_lines(text):
            r = parse_rule_line(line)
            if not r:
                continue
            stats["total"] += 1
            if r["disabled"]:
                stats["disabled"] += 1
                if is_critical_rule(r):
                    stats["critical_disabled"] += 1
                    if len(crit_examples) < 5:
                        crit_examples.append(f"{fname}:{ln} sid:{r['sid']} {r['msg'][:60]}")
                continue
            stats["enabled"] += 1
            if r["action"] in ("drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "sdrop", "block"):
                stats["drop"] += 1
            if r["action"] == "pass":
                stats["pass"] += 1
                if _broad_pass(r):
                    findings.append(finding("RUL-007", fname, ln, line.strip()[:200]))
            if r["sid"] is None:
                stats["no_sid"] += 1
                findings.append(finding("RUL-004", fname, ln, line.strip()[:200]))
            else:
                key = (r["gid"], r["sid"])
                if key in sids:
                    stats["duplicates"] += 1
                    pf, pl, pm = sids[key]
                    findings.append(finding("RUL-001", fname, ln, f"sid:{r['sid']} also at {pf}:{pl} ({pm[:50]})"))
                else:
                    sids[key] = (fname, ln, r["msg"])
            if not r["classtype"]:
                stats["no_classtype"] += 1
                if len(noclass_ex) < 3:
                    noclass_ex.append(f"{fname}:{ln} sid:{r['sid']}")
            if r["rev"] in (None, ""):
                stats["no_rev"] += 1
                if len(norev_ex) < 3:
                    norev_ex.append(f"{fname}:{ln} sid:{r['sid']}")
            if not r["msg"]:
                stats["no_msg"] += 1
                if len(nomsg_ex) < 3:
                    nomsg_ex.append(f"{fname}:{ln} sid:{r['sid']}")
    loc = rel(files[0], root) if files else ", ".join(str(p) for p in paths)
    if stats["enabled"] == 0:
        findings.append(finding("RUL-008", loc, 0, f"{stats['files']} file(s), {stats['total']} parsed, 0 enabled"))
    if stats["no_classtype"]:
        findings.append(finding("RUL-002", loc, 0, f"{stats['no_classtype']} rule(s), e.g. " + "; ".join(noclass_ex)))
    if stats["no_rev"]:
        findings.append(finding("RUL-003", loc, 0, f"{stats['no_rev']} rule(s), e.g. " + "; ".join(norev_ex)))
    if stats["no_msg"]:
        findings.append(finding("RUL-010", loc, 0, f"{stats['no_msg']} rule(s), e.g. " + "; ".join(nomsg_ex)))
    if stats["critical_disabled"]:
        sev = "high" if stats["critical_disabled"] >= 20 else "medium"
        findings.append(finding("RUL-005", loc, 0, f"{stats['critical_disabled']} critical rule(s) disabled, e.g. "
                                + "; ".join(crit_examples[:3]), severity=sev))
    if stats["total"] >= 10 and stats["disabled"] / max(stats["total"], 1) > 0.8:
        findings.append(finding("RUL-006", loc, 0, f"{stats['disabled']}/{stats['total']} signatures commented out"))
    if stale_files:
        findings.append(finding("SUR-081", stale_files[0], 0,
                                f"{len(stale_files)} rule file(s) older than {int(stale_days)} days "
                                f"(oldest {oldest:.0f} d)"))
    for tf in threshold_files or []:
        findings.extend(analyze_threshold(tf, root))
    return {"component": "rules", "files": [rel(f, root) for f in files], "findings": findings, "facts": stats}

def analyze_threshold(path: Path, root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    text = read_text(path)
    if text is None:
        return out
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.lower().startswith("suppress"):
            low = s.lower().replace(" ", "")
            if "sig_id0" in low or ("track" not in low and "ip" not in low.split("sig_id")[-1]):
                out.append(finding("RUL-009", rel(path, root), ln, s))
    return out
