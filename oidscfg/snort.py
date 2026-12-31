from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .address_helpers import addr_is_any
from .file_helpers import read_text, rel
from .rule_catalog import finding
from .signature_analyser import iter_rule_lines

# ═══════════════════════════════════════════════════════════════
# SNORT 2 (snort.conf) / SNORT 3 (snort.lua) ANALYSER
# ═══════════════════════════════════════════════════════════════


def _snort2_logical_lines(text: str) -> List[Tuple[int, str, bool]]:
    """Return (line_no, content, commented) with backslash continuation joined."""
    out: List[Tuple[int, str, bool]] = []
    for ln, joined in iter_rule_lines(text):
        s = joined.strip()
        if not s:
            continue
        commented = s.startswith("#")
        if commented:
            s = s.lstrip("#").strip()
        out.append((ln, s, commented))
    return out

def analyze_snort2(path: Path, text: str, root: Optional[Path] = None) -> Dict[str, Any]:
    fname = rel(path, root)
    findings: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {"version": 2}
    lines = _snort2_logical_lines(text)
    active = [(ln, s) for ln, s, c in lines if not c]
    def first(pred: Any) -> Tuple[int, str]:
        for ln, s in active:
            if pred(s):
                return ln, s
        return 0, ""
    # variables
    hl, hs = first(lambda s: re.match(r"^(ipvar|var)\s+HOME_NET\s+", s, re.I) is not None)
    hv = hs.split(None, 2)[2] if hs else ""
    facts["home_net"] = hv
    if not hs or addr_is_any(hv):
        findings.append(finding("SNR-001", fname, hl, hs or "HOME_NET not defined"))
    el, es = first(lambda s: re.match(r"^(ipvar|var)\s+EXTERNAL_NET\s+", s, re.I) is not None)
    if es and addr_is_any(es.split(None, 2)[2]):
        findings.append(finding("SNR-002", fname, el, es))
    # preprocessors
    pre = {s.split(None, 1)[1].split(":")[0].strip().lower(): ln
           for ln, s in active if s.lower().startswith("preprocessor ") and len(s.split(None, 1)) > 1}
    facts["preprocessors"] = sorted(pre)
    commented_pre = {s.split(None, 1)[1].split(":")[0].strip().lower(): ln
                     for ln, s, c in lines if c and s.lower().startswith("preprocessor ") and len(s.split()) > 1}
    def pre_missing(names: List[str], rid: str) -> None:
        if not any(n in pre for n in names):
            cl = next((commented_pre[n] for n in names if n in commented_pre), 0)
            findings.append(finding(rid, fname, cl,
                                    ("commented out: " if cl else "not configured: ") + "/".join(names)))
    pre_missing(["frag3_global", "frag3_engine"], "SNR-010")
    pre_missing(["stream5_global", "stream5_tcp", "stream6_global"], "SNR-011")
    pre_missing(["http_inspect", "http_inspect_server"], "SNR-012")
    pre_missing(["sfportscan"], "SNR-013")
    facts["frag"] = any(n in pre for n in ("frag3_global", "frag3_engine"))
    facts["stream"] = any(n in pre for n in ("stream5_global", "stream5_tcp"))
    facts["http"] = any(n in pre for n in ("http_inspect", "http_inspect_server"))
    for ln, s in active:
        if s.lower().startswith("preprocessor http_inspect_server") and \
                re.search(r"\b(server_flow_depth|flow_depth)\s+-1\b", s):
            findings.append(finding("SNR-014", fname, ln, s[:160]))
    # config
    cl, cs = first(lambda s: re.match(r"^config\s+checksum_mode\s*:\s*none", s, re.I) is not None)
    if cs:
        findings.append(finding("SNR-020", fname, cl, cs))
    for ln, s in active:
        if re.match(r"^config\s+disable_(decode|tcpopt|ipopt|ttcp)\w*_alerts", s, re.I):
            findings.append(finding("SNR-051", fname, ln, s))
            break
    ul, us = first(lambda s: re.match(r"^config\s+set_uid\s*:", s, re.I) is not None)
    if not us:
        findings.append(finding("SNR-050", fname, 0, "no config set_uid"))
    # outputs
    outs = [s for ln, s in active if s.lower().startswith("output ")]
    facts["outputs"] = [o.split(":")[0][7:].strip() for o in outs]
    if not outs:
        findings.append(finding("SNR-030", fname, 0, "no 'output' lines"))
    # includes
    inc_rules = [(ln, s, c) for ln, s, c in lines
                 if s.lower().startswith("include ") and s.lower().rstrip().endswith(".rules")]
    act_inc = [x for x in inc_rules if not x[2]]
    facts["rule_includes"] = len(act_inc)
    if not act_inc:
        findings.append(finding("SNR-040", fname, inc_rules[0][0] if inc_rules else 0,
                                f"{len(inc_rules)} include line(s), 0 active"))
    elif len(inc_rules) >= 4 and (len(inc_rules) - len(act_inc)) / len(inc_rules) > 0.5:
        findings.append(finding("SNR-041", fname, 0,
                                f"{len(inc_rules) - len(act_inc)}/{len(inc_rules)} rule includes commented"))
    return {"component": "snort", "files": [fname], "findings": findings, "facts": facts}

def strip_lua_comments(text: str) -> str:
    """Remove Lua -- line and --[[ ]] block comments (string-aware), keep line count."""
    out: List[str] = []
    i, n = 0, len(text)
    q: Optional[str] = None
    while i < n:
        ch = text[i]
        if q:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == q:
                q = None
            i += 1
            continue
        if ch in ("'", '"'):
            q = ch; out.append(ch); i += 1; continue
        if text.startswith("--", i):
            m = re.match(r"--\[(=*)\[", text[i:])
            if m:
                close = "]" + m.group(1) + "]"
                j = text.find(close, i)
                j = n if j < 0 else j + len(close)
                out.append("\n" * text.count("\n", i, j))
                i = j
                continue
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def lua_tables(code: str) -> Dict[str, Tuple[int, str]]:
    """Top-level 'name = { ... }' and 'name = value' assignments → (line, body)."""
    res: Dict[str, Tuple[int, str]] = {}
    for m in re.finditer(r"(?m)^\s*([A-Za-z_][\w.]*)\s*=\s*", code):
        name = m.group(1)
        start = m.end()
        line = code.count("\n", 0, m.start()) + 1
        if start < len(code) and code[start] == "{":
            depth, j = 0, start
            while j < len(code):
                if code[j] == "{":
                    depth += 1
                elif code[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            res.setdefault(name, (line, code[start:j + 1]))
        else:
            end = code.find("\n", start)
            res.setdefault(name, (line, code[start:end if end >= 0 else len(code)].strip()))
    return res

def analyze_snort3(path: Path, text: str, root: Optional[Path] = None) -> Dict[str, Any]:
    fname = rel(path, root)
    findings: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {"version": 3}
    code = strip_lua_comments(text)
    t = lua_tables(code)
    home = t.get("HOME_NET")
    hv = home[1].strip().strip("'\"") if home else ""
    facts["home_net"] = hv
    if not home or addr_is_any(hv):
        findings.append(finding("SNR-001", fname, home[0] if home else 0, f"HOME_NET = {hv or '(unset)'}"))
    ext = t.get("EXTERNAL_NET")
    if ext and addr_is_any(ext[1].strip().strip("'\"")):
        findings.append(finding("SNR-002", fname, ext[0], f"EXTERNAL_NET = {ext[1].strip()}"))
    def miss(names: List[str], rid: str) -> bool:
        if any(n in t for n in names):
            return False
        cl = 0
        for n in names:
            m = re.search(r"(?m)^\s*--\s*" + re.escape(n) + r"\s*=", text)
            if m:
                cl = text.count("\n", 0, m.start()) + 1
                break
        findings.append(finding(rid, fname, cl, ("commented out: " if cl else "not configured: ") + "/".join(names)))
        return True
    facts["frag"] = not miss(["stream_ip"], "SNR-010")
    facts["stream"] = not miss(["stream_tcp"], "SNR-011")
    facts["http"] = not miss(["http_inspect"], "SNR-012")
    miss(["port_scan"], "SNR-013")
    hi = t.get("http_inspect")
    if hi and re.search(r"(response_depth|server_flow_depth)\s*=\s*-1", hi[1]):
        findings.append(finding("SNR-014", fname, hi[0], "http_inspect response_depth = -1"))
    ce = re.search(r"checksum_eval\s*=\s*['\"]none['\"]", code)
    if ce:
        findings.append(finding("SNR-020", fname, code.count("\n", 0, ce.start()) + 1, ce.group(0)))
    outs = [n for n in t if n.startswith(("alert_", "unified2", "log_"))]
    facts["outputs"] = outs
    if not outs:
        findings.append(finding("SNR-030", fname, 0, "no alert_* / unified2 / log_* module"))
    ips = t.get("ips")
    has_rules = False
    if ips:
        body = ips[1]
        if re.search(r"\b(include|rules)\s*=", body) or re.search(r"enable_builtin_rules\s*=\s*true", body):
            has_rules = True
    if re.search(r"(?m)^\s*include\s*\(?\s*['\"].*\.rules", code):
        has_rules = True
    facts["rule_includes"] = 1 if has_rules else 0
    if not has_rules:
        findings.append(finding("SNR-040", fname, ips[0] if ips else 0, "ips has no rules/include"))
    if not re.search(r"\bset_uid\b|\buid\s*=", code):
        findings.append(finding("SNR-050", fname, 0, "process = { set_uid = ... } not set"))
    return {"component": "snort", "files": [fname], "findings": findings, "facts": facts}

def analyze_snort(path: Path, root: Optional[Path] = None) -> Dict[str, Any]:
    text = read_text(path)
    if text is None:
        return {"component": "snort", "files": [rel(path, root)],
                "findings": [finding("SNR-000", rel(path, root), 0, "not readable")], "facts": {}}
    if path.suffix == ".lua" or re.search(r"(?m)^\s*[A-Za-z_]+\s*=\s*\{", text) and "preprocessor" not in text:
        return analyze_snort3(path, text, root)
    return analyze_snort2(path, text, root)
