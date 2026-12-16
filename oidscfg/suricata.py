from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re
import stat

from .address_helpers import addr_is_any, broad_prefixes
from .config import CONFIG
from .file_helpers import human_size, parse_size, read_text, rel, truthy
from .rule_catalog import finding
from .signature_analyser import analyze_rules
from .yaml_parser import YamlError, _yaml_strip_comment, parse_yaml, ydig

# ═══════════════════════════════════════════════════════════════
# SURICATA ANALYSER
# ═══════════════════════════════════════════════════════════════


SURICATA_KEY_PROTOCOLS = ["tls", "http", "dns", "smb", "ssh", "smtp", "ftp", "krb5", "dcerpc", "rdp", "quic"]
SURICATA_CRITICAL_PROTOCOLS = {"tls", "http", "dns", "smb"}
EVE_KEY_TYPES = ["dns", "tls", "http", "files", "flow"]

def remap_path(p: str, base: Path, root: Optional[Path]) -> List[Path]:
    """Candidate on-disk locations for a config-referenced path (handles mounted images)."""
    cands: List[Path] = []
    pp = Path(p)
    if pp.is_absolute():
        if root:
            cands.append(root / str(pp).lstrip("/"))
        cands.append(pp)
    else:
        cands.append(base / pp)
        if root:
            cands.append(root / pp)
    return cands

def _first_existing(cands: List[Path]) -> Optional[Path]:
    for c in cands:
        if c.exists():
            return c
    return None

def _eve_outputs(outputs: Any) -> List[Tuple[int, Dict[str, Any]]]:
    res: List[Tuple[int, Dict[str, Any]]] = []
    if not isinstance(outputs, list):
        return res
    for i, o in enumerate(outputs):
        if isinstance(o, dict) and "eve-log" in o:
            v = o["eve-log"]
            res.append((i, v if isinstance(v, dict) else {}))
    return res

def _eve_types(eve: Dict[str, Any]) -> List[str]:
    names: List[str] = []
    for t in eve.get("types") or []:
        if isinstance(t, str):
            names.append(t.lower())
        elif isinstance(t, dict):
            for k, v in t.items():
                en = True
                if isinstance(v, dict) and truthy(v.get("enabled")) is False:
                    en = False
                if en:
                    names.append(str(k).lower())
    return names

def _inline_mode(cfg: Dict[str, Any]) -> Tuple[bool, str]:
    nfq = cfg.get("nfq")
    afp = cfg.get("af-packet")
    if isinstance(afp, list):
        for it in afp:
            if isinstance(it, dict) and str(it.get("copy-mode", "")).lower() in ("ips", "tap"):
                return True, f"af-packet copy-mode {it.get('copy-mode')} on {it.get('interface')}"
    if isinstance(nfq, dict) and str(nfq.get("mode", "")).lower() in ("accept", "repeat", "route"):
        if truthy(ydig(cfg, "suricata.inline")) or cfg.get("_nfq_used"):
            return True, "nfq"
    for k in ("ipfw", "netmap", "dpdk"):
        sec = cfg.get(k)
        if isinstance(sec, list) and any(isinstance(x, dict) and str(x.get("copy-mode", "")).lower() in ("ips", "tap")
                                        for x in sec):
            return True, f"{k} copy-mode ips"
        if isinstance(sec, dict) and isinstance(sec.get("interfaces"), list) and \
                any(isinstance(x, dict) and str(x.get("copy-mode", "")).lower() in ("ips", "tap")
                    for x in sec["interfaces"]):
            return True, f"{k} copy-mode ips"
    if str(ydig(cfg, "runmode", "") or "").lower() == "ips" or str(ydig(cfg, "ips.mode", "") or "").lower() == "ips":
        return True, "ips runmode"
    return False, ""

def analyze_suricata(path: Path, rules_dir: Optional[Path] = None, root: Optional[Path] = None,
                     update_yaml: Optional[Path] = None) -> Dict[str, Any]:
    fname = rel(path, root)
    findings: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {"parsed": False}
    text = read_text(path)
    problem = "file not readable" if text is None else ""
    cfg: Any = None
    lines: Dict[str, int] = {}
    if text is not None:
        try:
            cfg, lines = parse_yaml(text)
            problem = "" if isinstance(cfg, dict) else "top level is not a mapping"
        except YamlError as e:
            problem = str(e)
    if problem:
        findings.append(finding("SUR-000", fname, 0, problem))
        return {"component": "suricata", "files": [fname], "findings": findings, "facts": facts}
    facts["parsed"] = True
    L = lambda p: lines.get(p, 0)
    base = path.parent
    # include: files (Suricata supports top-level include)
    inc = cfg.get("include")
    for incp in ([inc] if isinstance(inc, str) else (inc or [])):
        ip = _first_existing(remap_path(str(incp), base, root))
        if ip:
            try:
                sub, _ = parse_yaml(read_text(ip) or "")
                if isinstance(sub, dict):
                    for k, v in sub.items():
                        cfg.setdefault(k, v)
            except YamlError:
                pass
    # ── variables ───────────────────────────────────────────────
    home = ydig(cfg, "vars.address-groups.HOME_NET")
    ext = ydig(cfg, "vars.address-groups.EXTERNAL_NET")
    facts["home_net"] = home
    if home is None or addr_is_any(home):
        findings.append(finding("SUR-001", fname, L("vars.address-groups.HOME_NET"), f"HOME_NET: {home!r}"))
    else:
        bp = broad_prefixes(home)
        if bp:
            findings.append(finding("SUR-002", fname, L("vars.address-groups.HOME_NET"),
                                    "broad entries: " + ", ".join(bp)))
    ext_s = str(ext or "").replace(" ", "").strip('"').strip("'")
    if ext is None or (home is not None and ext_s == str(home).replace(" ", "").strip('"')):
        findings.append(finding("SUR-003", fname, L("vars.address-groups.EXTERNAL_NET"), f"EXTERNAL_NET: {ext!r}"))
    # ── rule files ──────────────────────────────────────────────
    rfiles = cfg.get("rule-files")
    drp = str(cfg.get("default-rule-path") or "/var/lib/suricata/rules")
    facts["default_rule_path"] = drp
    rule_paths: List[Path] = []
    if not rfiles:
        findings.append(finding("SUR-010", fname, L("rule-files"), f"rule-files: {rfiles!r}"))
    else:
        if not isinstance(rfiles, list):
            rfiles = [rfiles]
        rbase_cands = ([rules_dir] if rules_dir else []) + remap_path(drp, base, root) + [base / "rules"]
        for i, rf in enumerate(rfiles):
            rf_s = str(rf)
            cands: List[Path] = []
            if Path(rf_s).is_absolute():
                cands = remap_path(rf_s, base, root)
            else:
                cands = [c / rf_s for c in rbase_cands if c]
            found = _first_existing(cands)
            if found:
                rule_paths.append(found)
            elif rules_dir or root or any(c.exists() for c in rbase_cands if c):
                findings.append(finding("SUR-011", fname, L(f"rule-files[{i}]"), rf_s))
    facts["rule_paths"] = [str(p) for p in rule_paths]
    # ── app-layer ───────────────────────────────────────────────
    protos = ydig(cfg, "app-layer.protocols") or {}
    disabled: List[str] = []
    detonly: List[str] = []
    if isinstance(protos, dict):
        for pname in SURICATA_KEY_PROTOCOLS:
            sec = protos.get(pname)
            if not isinstance(sec, dict):
                continue
            en = sec.get("enabled")
            sub_en = []
            for sub in ("tcp", "udp"):
                if isinstance(sec.get(sub), dict) and "enabled" in sec[sub]:
                    sub_en.append(truthy(sec[sub].get("enabled")))
            ln = L(f"app-layer.protocols.{pname}.enabled") or L(f"app-layer.protocols.{pname}")
            if str(en).lower() == "detection-only":
                detonly.append(pname)
                findings.append(finding("SUR-021", fname, ln, f"{pname}: detection-only"))
            elif truthy(en) is False or (en is None and sub_en and not any(sub_en)):
                disabled.append(pname)
                sev = "high" if pname in SURICATA_CRITICAL_PROTOCOLS else "medium"
                findings.append(finding("SUR-020", fname, ln, f"app-layer.protocols.{pname}.enabled: no", severity=sev))
    facts["app_disabled"] = disabled
    facts["app_detection_only"] = detonly
    # ── stream engine ───────────────────────────────────────────
    depth = parse_size(ydig(cfg, "stream.reassembly.depth"))
    memcap = parse_size(ydig(cfg, "stream.memcap"))
    rmemcap = parse_size(ydig(cfg, "stream.reassembly.memcap"))
    facts.update({"stream_depth": depth, "stream_memcap": memcap, "reasm_memcap": rmemcap})
    if depth is not None and depth != 0 and depth < int(CONFIG.get("min_stream_depth", 1048576)):
        findings.append(finding("SUR-030", fname, L("stream.reassembly.depth"), f"depth = {human_size(depth)}"))
    if memcap is not None and memcap < int(CONFIG.get("min_stream_memcap", 67108864)):
        findings.append(finding("SUR-031", fname, L("stream.memcap"), f"memcap = {human_size(memcap)}"))
    if rmemcap is not None and rmemcap < int(CONFIG.get("min_reasm_memcap", 134217728)):
        findings.append(finding("SUR-032", fname, L("stream.reassembly.memcap"),
                                f"reassembly.memcap = {human_size(rmemcap)}"))
    if truthy(ydig(cfg, "stream.checksum-validation")) is False:
        findings.append(finding("SUR-033", fname, L("stream.checksum-validation"), "stream.checksum-validation: no"))
    if truthy(ydig(cfg, "stream.midstream")) is True:
        findings.append(finding("SUR-035", fname, L("stream.midstream"), "stream.midstream: true"))
    for k in ("request-body-limit", "response-body-limit"):
        v = parse_size(ydig(cfg, f"app-layer.protocols.http.libhtp.default-config.{k}"))
        if v is not None and 0 < v < 16384:
            findings.append(finding("SUR-034", fname, L(f"app-layer.protocols.http.libhtp.default-config.{k}"),
                                    f"{k} = {human_size(v)}"))
    # ── outputs ─────────────────────────────────────────────────
    outputs = cfg.get("outputs")
    eves = _eve_outputs(outputs)
    enabled_eves = [(i, e) for i, e in eves if truthy(e.get("enabled")) is not False]
    facts["eve_enabled"] = bool(enabled_eves)
    all_types: List[str] = []
    community = False
    if not enabled_eves:
        ln = L(f"outputs[{eves[0][0]}]") if eves else L("outputs")
        findings.append(finding("SUR-040", fname, ln, "eve-log disabled" if eves else "no eve-log output defined"))
    else:
        for i, e in enabled_eves:
            all_types.extend(_eve_types(e))
            if truthy(e.get("community-id")) is True:
                community = True
        idx = enabled_eves[0][0]
        if "alert" not in all_types:
            findings.append(finding("SUR-041", fname, L(f"outputs[{idx}].eve-log.types") or L(f"outputs[{idx}]"),
                                    "types: " + ", ".join(all_types)))
        missing = [t for t in EVE_KEY_TYPES if t not in all_types]
        if missing:
            findings.append(finding("SUR-042", fname, L(f"outputs[{idx}].eve-log.types") or L(f"outputs[{idx}]"),
                                    "missing types: " + ", ".join(missing)))
        if not community:
            findings.append(finding("SUR-044", fname, L(f"outputs[{idx}].eve-log"), "community-id: false/absent"))
    facts["eve_types"] = sorted(set(all_types))
    facts["community_id"] = community
    stats_en = truthy(ydig(cfg, "stats.enabled"))
    if stats_en is False or (enabled_eves and "stats" not in all_types and stats_en is not True):
        findings.append(finding("SUR-043", fname, L("stats.enabled") or L("stats"),
                                f"stats.enabled: {ydig(cfg, 'stats.enabled')!r}"))
    facts["stats"] = stats_en is not False
    # ── capture / inline ────────────────────────────────────────
    afp = cfg.get("af-packet")
    if isinstance(afp, list):
        ifaces = [str(x.get("interface")) for x in afp if isinstance(x, dict) and x.get("interface")]
        if ifaces and all(i == "default" for i in ifaces):
            findings.append(finding("SUR-054", fname, L("af-packet"), "only 'interface: default' defined"))
        facts["interfaces"] = [i for i in ifaces if i != "default"]
    if truthy(ydig(cfg, "capture.disable-offloading")) is False:
        findings.append(finding("SUR-055", fname, L("capture.disable-offloading"), "capture.disable-offloading: false"))
    inline, how = _inline_mode(cfg)
    facts["inline"] = inline
    facts["inline_how"] = how
    nfq = cfg.get("nfq")
    if isinstance(nfq, dict) and truthy(nfq.get("fail-open")) is True:
        findings.append(finding("SUR-052", fname, L("nfq.fail-open"), "nfq.fail-open: yes"))
    ep = ydig(cfg, "exception-policy")
    if isinstance(ep, str) and ep.lower() in ("ignore", "pass-packet", "pass-flow"):
        findings.append(finding("SUR-053", fname, L("exception-policy"), f"exception-policy: {ep}"))
    if str(ydig(cfg, "detect.profile", "") or "").lower() == "low":
        findings.append(finding("SUR-090", fname, L("detect.profile"), "detect.profile: low"))
    # ── unix socket ─────────────────────────────────────────────
    uc = cfg.get("unix-command")
    if isinstance(uc, dict) and str(uc.get("enabled", "")).lower() in ("yes", "true", "auto"):
        sock = str(uc.get("filename") or "/var/run/suricata/suricata-command.socket")
        if not sock.startswith("/"):
            sock = "/var/run/suricata/" + sock
        sdir = str(Path(sock).parent)
        if sdir in ("/tmp", "/var/tmp", "/dev/shm") or sdir.startswith(("/tmp/", "/var/tmp/")):
            findings.append(finding("SUR-060", fname, L("unix-command.filename") or L("unix-command"),
                                    f"socket: {sock}"))
        sp = _first_existing(remap_path(sock, base, root)) if root else None
        if sp:
            try:
                mode = sp.stat().st_mode
                if mode & stat.S_IWOTH:
                    findings.append(finding("SUR-061", rel(sp, root), 0, f"mode {stat.filemode(mode)}"))
                pmode = sp.parent.stat().st_mode
                if pmode & stat.S_IWOTH and not (pmode & stat.S_ISVTX) and sdir not in ("/tmp", "/var/tmp"):
                    findings.append(finding("SUR-060", rel(sp.parent, root), 0,
                                            f"directory mode {stat.filemode(pmode)}"))
            except OSError:
                pass
    # ── privileges ──────────────────────────────────────────────
    ra = cfg.get("run-as")
    user = str(ydig(cfg, "run-as.user", "") or "") if isinstance(ra, dict) else ""
    if not user or user == "root":
        findings.append(finding("SUR-070", fname, L("run-as.user") or L("run-as"), f"run-as.user: {user or '(unset)'}"))
    # ── rules analysis (feeds drop-vs-inline check) ─────────────
    rules_res: Optional[Dict[str, Any]] = None
    tpaths: List[Path] = []
    tfile = cfg.get("threshold-file")
    if tfile:
        tp = _first_existing(remap_path(str(tfile), base, root))
        if tp:
            tpaths.append(tp)
    if rule_paths or rules_dir:
        rules_res = analyze_rules(rule_paths or [rules_dir], root, tpaths)  # type: ignore[list-item]
        rf = rules_res["facts"]
        if rf["drop"] and not inline:
            findings.append(finding("SUR-050", fname, 0,
                                    f"{rf['drop']} drop/reject rule(s) loaded; capture is passive (IDS)"))
        if inline and rf["enabled"] and not rf["drop"]:
            findings.append(finding("SUR-051", fname, 0, f"inline via {how}; 0 drop rules"))
    # ── update.yaml ─────────────────────────────────────────────
    upd = update_yaml
    if upd is None:
        for c in (base / "update.yaml", base.parent / "suricata-update" / "update.yaml"):
            if c.is_file():
                upd = c
                break
    upd_files: List[str] = []
    if upd and upd.is_file():
        upd_files.append(rel(upd, root))
        findings.extend(analyze_update_yaml(upd, root))
    files = [fname] + upd_files
    return {"component": "suricata", "files": files, "findings": findings, "facts": facts, "rules": rules_res}

def analyze_update_yaml(path: Path, root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fname = rel(path, root)
    text = read_text(path) or ""
    for ln, raw in enumerate(text.splitlines(), 1):
        s = _yaml_strip_comment(raw).strip()
        if not s:
            continue
        m = re.search(r"\bhttp://[^\s'\"]+", s)
        if m:
            out.append(finding("SUR-080", fname, ln, m.group(0)))
    try:
        data, lines = parse_yaml(text)
    except YamlError:
        return out
    if isinstance(data, dict):
        dis = data.get("disable-conf")
        groups = 0
        for key in ("disable", "disabled"):
            v = data.get(key)
            if isinstance(v, list):
                groups += sum(1 for x in v if isinstance(x, str) and x.startswith(("re:", "group:")))
        dc = _first_existing(remap_path(str(dis), path.parent, root)) if isinstance(dis, str) else None
        if dc:
            for ln, raw in enumerate((read_text(dc) or "").splitlines(), 1):
                s = raw.strip()
                if s.startswith(("re:", "group:")):
                    groups += 1
        if groups >= 3:
            out.append(finding("SUR-082", fname, lines.get("disable-conf", 0), f"{groups} group/regex-wide disables"))
    return out
