from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import os
import re

from .file_helpers import read_text, rel
from .rule_catalog import finding

# ═══════════════════════════════════════════════════════════════
# ZEEK ANALYSER (local.zeek, node.cfg, networks.cfg, zeekctl.cfg)
# ═══════════════════════════════════════════════════════════════


ZEEK_FILES = {"local": ("local.zeek", "local.bro"), "node": ("node.cfg",), "networks": ("networks.cfg",),
    "zeekctl": ("zeekctl.cfg", "broctl.cfg"),}

ZEEK_RECOMMENDED = [("misc/scan", "scan detection"), ("misc/detect-traceroute", "traceroute detection"),
    ("protocols/ssh/detect-bruteforcing", "SSH brute force"),
    ("protocols/http/detect-sqli", "HTTP SQL injection"), ("frameworks/files/hash-all-files", "file hashing"),
    ("frameworks/files/detect-MHR", "Team Cymru MHR lookups"),
    ("protocols/dns/detect-external-names", "DNS rebinding"), ("protocols/ftp/detect", "FTP detections"),]

def find_zeek_files(d: Path, depth: int = 5) -> Dict[str, Path]:
    found: Dict[str, Path] = {}
    if d.is_file():
        for k, names in ZEEK_FILES.items():
            if d.name in names:
                found[k] = d
        d = d.parent
    base_depth = len(d.parts)
    for dirpath, dirnames, filenames in os.walk(d):
        if len(Path(dirpath).parts) - base_depth >= depth:
            dirnames[:] = []
        for k, names in ZEEK_FILES.items():
            if k in found:
                continue
            for n in names:
                if n in filenames:
                    found[k] = Path(dirpath) / n
                    break
    return found

def zeek_strip(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw
        q = False
        cut = len(s)
        for i, ch in enumerate(s):
            if ch == '"':
                q = not q
            elif ch == "#" and not q:
                cut = i
                break
        s = s[:cut].strip()
        if s:
            out.append((ln, s))
    return out

def _norm_load(x: str) -> str:
    x = x.strip().strip('"')
    x = re.sub(r"\.(zeek|bro)$", "", x)
    for pre in ("policy/", "base/", "./"):
        if x.startswith(pre):
            x = x[len(pre):]
    return x

def analyze_zeek(files: Dict[str, Path], root: Optional[Path] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {}
    flist = [rel(p, root) for p in files.values()]
    local = files.get("local")
    loads: Dict[str, int] = {}
    unloads: List[Tuple[int, str]] = []
    redefs: List[Tuple[int, str]] = []
    code_lines: List[Tuple[int, str]] = []
    lf = rel(local, root) if local else ""
    if not local:
        findings.append(finding("ZEK-000", flist[0] if flist else "(zeek)", 0, "local.zeek not found"))
    else:
        code_lines = zeek_strip(read_text(local) or "")
        # follow @load of site-local scripts one level deep
        extra: List[Tuple[int, str]] = []
        for ln, s in code_lines:
            m = re.match(r"^@load\s+(\S+)", s)
            if m:
                p = local.parent / (m.group(1).strip('"'))
                for cand in (p, p.with_suffix(".zeek"), p / "__load__.zeek"):
                    if cand.is_file() and cand != local:
                        extra.extend(zeek_strip(read_text(cand) or ""))
                        break
        for ln, s in code_lines + extra:
            m = re.match(r"^@load(?:-sigs)?\s+(\S+)", s)
            if m:
                loads.setdefault(_norm_load(m.group(1)), ln)
            m = re.match(r"^@unload\s+(\S+)", s)
            if m:
                unloads.append((ln, m.group(1)))
            if s.startswith("redef "):
                redefs.append((ln, s))
        allcode = "\n".join(s for _, s in code_lines + extra)
        facts["loads"] = sorted(loads)
        if not any(k.startswith("protocols/ssl/validate-certs") for k in loads):
            findings.append(finding("ZEK-001", lf, 0, "@load protocols/ssl/validate-certs missing"))
        facts["validate_certs"] = any(k.startswith("protocols/ssl/validate-certs") for k in loads)
        if not re.search(r"Notice::|hook\s+Notice::policy|frameworks/notice", allcode):
            findings.append(finding("ZEK-002", lf, 0, "no Notice:: configuration"))
        intel = any(k.startswith("frameworks/intel") for k in loads)
        facts["intel"] = intel
        if not intel:
            findings.append(finding("ZEK-003", lf, 0, "@load frameworks/intel/seen missing"))
        elif "Intel::read_files" not in allcode:
            findings.append(finding("ZEK-004", lf, loads.get("frameworks/intel/seen", 0), "Intel::read_files not set"))
        facts["intel_feeds"] = "Intel::read_files" in allcode
        for ln, s in redefs:
            if re.search(r"ignore_checksums\s*=\s*T\b", s):
                findings.append(finding("ZEK-010", lf, ln, s))
            if re.search(r"Log::default_rotation_interval\s*=\s*0", s):
                findings.append(finding("ZEK-005", lf, ln, s))
        for ln, u in unloads:
            if "protocols/" in u or "frameworks/files" in u or "analyzer" in u:
                findings.append(finding("ZEK-011", lf, ln, f"@unload {u}"))
        for m in re.finditer(r"Analyzer::disable_analyzer\s*\(\s*([^)]+)\)", allcode):
            ln = next((l for l, s in code_lines + extra if m.group(0)[:30] in s), 0)
            findings.append(finding("ZEK-011", lf, ln, m.group(0)))
        missing = [desc for path, desc in ZEEK_RECOMMENDED if path not in loads]
        facts["detections_missing"] = missing
        if len(missing) >= 3:
            findings.append(finding("ZEK-008", lf, 0, "not loaded: " + ", ".join(missing)))
        if not any("json-logs" in k for k in loads) and "LogAscii::use_json" not in allcode:
            findings.append(finding("ZEK-009", lf, 0, "tuning/json-logs not loaded"))
        if not any("community-id" in k for k in loads):
            findings.append(finding("ZEK-012", lf, 0, "community-id-logging not loaded"))
        facts["community_id"] = any("community-id" in k for k in loads)
        facts["file_hashing"] = "frameworks/files/hash-all-files" in loads
    # networks.cfg
    nets = files.get("networks")
    cidrs: List[str] = []
    if nets:
        for ln, raw in enumerate((read_text(nets) or "").splitlines(), 1):
            s = raw.split("#", 1)[0].strip()
            if s:
                tok = s.split()[0]
                try:
                    ipaddress.ip_network(tok, strict=False)
                    cidrs.append(tok)
                except ValueError:
                    pass
    facts["local_nets"] = cidrs
    if not cidrs:
        findings.append(finding("ZEK-006", rel(nets, root) if nets else "networks.cfg", 0,
                                "file empty" if nets else "file not found"))
    # node.cfg
    node = files.get("node")
    ifaces: List[str] = []
    if node:
        cur: Dict[str, str] = {}
        sections: List[Dict[str, str]] = []
        for raw in (read_text(node) or "").splitlines():
            s = raw.split("#", 1)[0].strip()
            if not s:
                continue
            if s.startswith("[") and s.endswith("]"):
                cur = {"_name": s[1:-1]}
                sections.append(cur)
            elif "=" in s:
                k, v = s.split("=", 1)
                cur[k.strip().lower()] = v.strip()
        for sec in sections:
            if sec.get("type", "").lower() in ("standalone", "worker") and sec.get("interface"):
                ifaces.append(sec["interface"])
        if not ifaces:
            findings.append(finding("ZEK-007", rel(node, root), 0,
                                    f"{len(sections)} node section(s), none with interface="))
    facts["interfaces"] = ifaces
    # zeekctl.cfg
    zc = files.get("zeekctl")
    if zc:
        kv: Dict[str, Tuple[int, str]] = {}
        for ln, raw in enumerate((read_text(zc) or "").splitlines(), 1):
            s = raw.split("#", 1)[0].strip()
            if "=" in s:
                k, v = s.split("=", 1)
                kv[k.strip().lower()] = (ln, v.strip())
        rot = kv.get("logrotationinterval")
        if rot and rot[1].strip() in ("0", "0sec", "0secs"):
            findings.append(finding("ZEK-005", rel(zc, root), rot[0], f"LogRotationInterval = {rot[1]}"))
        exp = kv.get("logexpireinterval")
        if not exp or exp[1].strip() in ("0", ""):
            findings.append(finding("ZEK-013", rel(zc, root), exp[0] if exp else 0,
                                    f"LogExpireInterval = {exp[1] if exp else '(unset)'}"))
        facts["log_rotation"] = not (rot and rot[1].strip() in ("0", "0sec", "0secs"))
    return {"component": "zeek", "files": flist, "findings": findings, "facts": facts}
