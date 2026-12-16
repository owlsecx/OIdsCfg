from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import re
import xml.etree.ElementTree as ET

from .config import CONFIG
from .file_helpers import read_text, rel
from .rule_catalog import finding

# ═══════════════════════════════════════════════════════════════
# WAZUH / OSSEC ANALYSER (ossec.conf)
# ═══════════════════════════════════════════════════════════════


_SAMPLE_CLUSTER_KEYS = {"", "fd3350b86d239654e34866ab3c4988a8", "c98b62a9b6169ac5f67dae55ae4a9088",
                        "changeme", "key", "secret"}

def parse_ossec_xml(text: str) -> ET.Element:
    """ossec.conf may hold several <ossec_config> roots; wrap them in one element."""
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    body = re.sub(r"<!DOCTYPE[^>]*>", "", body)
    return ET.fromstring("<oidscfg_root>" + body + "</oidscfg_root>")

def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0

def _x(el: Optional[ET.Element], tag: str, default: str = "") -> str:
    if el is None:
        return default
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text is not None else default

def analyze_wazuh(path: Path, root: Optional[Path] = None) -> Dict[str, Any]:
    fname = rel(path, root)
    findings: List[Dict[str, Any]] = []
    facts: Dict[str, Any] = {"parsed": False}
    text = read_text(path)
    if text is None:
        findings.append(finding("WAZ-000", fname, 0, "file not readable"))
        return {"component": "wazuh", "files": [fname], "findings": findings, "facts": facts}
    try:
        top = parse_ossec_xml(text)
    except ET.ParseError as e:
        findings.append(finding("WAZ-000", fname, getattr(e, "position", (0, 0))[0], str(e)))
        return {"component": "wazuh", "files": [fname], "findings": findings, "facts": facts}
    facts["parsed"] = True
    cfgs = top.findall("ossec_config") or [top]
    def all_(tag: str) -> List[ET.Element]:
        out: List[ET.Element] = []
        for c in cfgs:
            out.extend(c.findall(tag))
        return out
    def one(tag: str) -> Optional[ET.Element]:
        a = all_(tag)
        return a[0] if a else None
    is_agent = one("client") is not None and one("remote") is None
    facts["role"] = "agent" if is_agent else "manager"
    # syscheck
    sc = one("syscheck")
    dirs = all_("syscheck/directories")
    sc_disabled = sc is None or _x(sc, "disabled", "no").lower() == "yes" or not dirs
    facts["fim"] = not sc_disabled
    if sc_disabled:
        findings.append(finding("WAZ-001", fname, _line_of(text, "<syscheck>"),
                                "missing" if sc is None else ("disabled" if _x(sc, "disabled") == "yes"
                                                              else "no <directories>")))
    else:
        freq = _x(sc, "frequency", "43200")
        try:
            fv = int(freq)
        except ValueError:
            fv = 43200
        if fv > int(CONFIG.get("max_syscheck_freq", 43200)):
            findings.append(finding("WAZ-002", fname, _line_of(text, "<frequency>" + freq),
                                    f"frequency = {fv}s ({fv / 3600:.1f} h)"))
        rt = [d for d in dirs if d.get("realtime", "no").lower() == "yes" or d.get("whodata", "no").lower() == "yes"]
        facts["fim_realtime"] = bool(rt)
        if not rt:
            findings.append(finding("WAZ-003", fname, _line_of(text, "<directories"),
                                    f"{len(dirs)} directories entry(ies), none realtime/whodata"))
    # rootcheck
    rc = one("rootcheck")
    rc_off = rc is not None and _x(rc, "disabled", "no").lower() == "yes"
    facts["rootcheck"] = rc is not None and not rc_off
    if rc_off or rc is None:
        findings.append(finding("WAZ-010", fname, _line_of(text, "<rootcheck>"),
                                "disabled" if rc_off else "<rootcheck> missing"))
    # active-response
    ars = [a for a in all_("active-response") if _x(a, "disabled", "no").lower() != "yes" and
           (a.find("command") is not None)]
    facts["active_response"] = bool(ars)
    if ars and not is_agent:
        wl = [w.text.strip() for w in all_("global/white_list") if w.text and w.text.strip()]
        facts["ar_whitelist"] = wl
        if not wl:
            findings.append(finding("WAZ-020", fname, _line_of(text, "<active-response>"),
                                    f"{len(ars)} active-response block(s), 0 <white_list> entries"))
        for a in ars:
            cmd = _x(a, "command")
            if cmd in ("firewall-drop", "host-deny", "route-null", "firewalld-drop", "netsh") and not _x(a, "timeout"):
                findings.append(finding("WAZ-021", fname, _line_of(text, f"<command>{cmd}</command>"),
                                        f"{cmd} without <timeout>"))
                break
    # remote
    for r in all_("remote"):
        conn = _x(r, "connection", "secure").lower()
        proto = _x(r, "protocol", "tcp" if conn == "secure" else "udp").lower()
        allowed = [a.text.strip() for a in r.findall("allowed-ips") if a.text]
        if conn == "syslog":
            facts["remote_syslog"] = True
            if not allowed:
                findings.append(finding("WAZ-031", fname, _line_of(text, "<connection>syslog"), "no <allowed-ips>"))
            elif "udp" in proto and any(a in ("any", "0.0.0.0/0", "0.0.0.0", "::/0") for a in allowed):
                findings.append(finding("WAZ-030", fname, _line_of(text, "<connection>syslog"),
                                        f"protocol {proto}, allowed-ips {', '.join(allowed)}"))
        elif conn == "secure" and proto == "udp":
            findings.append(finding("WAZ-101", fname, _line_of(text, "<protocol>udp"), "secure over udp"))
    # auth
    au = one("auth")
    if au is not None and not is_agent and _x(au, "disabled", "no").lower() != "yes":
        if _x(au, "use_password", "no").lower() != "yes":
            findings.append(finding("WAZ-040", fname, _line_of(text, "<auth>"),
                                    f"use_password = {_x(au, 'use_password', '(unset → no)')}"))
        if not _x(au, "ssl_agent_ca"):
            findings.append(finding("WAZ-041", fname, _line_of(text, "<auth>"), "no <ssl_agent_ca>"))
    # global / email / alerts
    gl = one("global")
    if gl is not None and _x(gl, "email_notification", "no").lower() == "yes":
        smtp = _x(gl, "smtp_server")
        if smtp and smtp.lower() not in ("localhost", "127.0.0.1", "::1"):
            findings.append(finding("WAZ-050", fname, _line_of(text, "<smtp_server>"), f"smtp_server = {smtp}"))
    if gl is not None and _x(gl, "jsonout_output", "yes").lower() == "no" and not is_agent:
        findings.append(finding("WAZ-071", fname, _line_of(text, "<jsonout_output>"), "jsonout_output = no"))
    al = one("alerts")
    if al is not None:
        lvl = _x(al, "log_alert_level", "3")
        try:
            lv = int(lvl)
        except ValueError:
            lv = 3
        facts["log_alert_level"] = lv
        if lv > int(CONFIG.get("max_log_alert_level", 3)):
            findings.append(finding("WAZ-070", fname, _line_of(text, "<log_alert_level>"),
                                    f"log_alert_level = {lv}", severity="high" if lv >= 7 else None))
    # vulnerability detection
    vd = one("vulnerability-detection") or one("vulnerability-detector")
    if vd is None:
        for w in all_("wodle"):
            if w.get("name") == "vulnerability-detector":
                vd = w
    vd_on = vd is not None and (_x(vd, "enabled", "no").lower() == "yes" or _x(vd, "disabled", "yes").lower() == "no")
    facts["vuln"] = vd_on
    if not vd_on and not is_agent:
        findings.append(finding("WAZ-060", fname, _line_of(text, "vulnerability-detect"),
                                "disabled" if vd is not None else "not configured"))
    # localfile
    lfs = all_("localfile")
    facts["localfiles"] = len(lfs)
    if not lfs:
        findings.append(finding("WAZ-080", fname, 0, "0 <localfile> blocks"))
    # sca / syscollector
    sca = one("sca")
    if sca is not None and _x(sca, "enabled", "yes").lower() == "no":
        findings.append(finding("WAZ-090", fname, _line_of(text, "<sca>"), "sca disabled"))
    facts["sca"] = not (sca is not None and _x(sca, "enabled", "yes").lower() == "no")
    sysc = [w for w in all_("wodle") if w.get("name") == "syscollector"]
    if not sysc or _x(sysc[0], "disabled", "no").lower() == "yes":
        findings.append(finding("WAZ-091", fname, _line_of(text, 'name="syscollector"'),
                                "disabled" if sysc else "not configured"))
    facts["syscollector"] = bool(sysc) and _x(sysc[0], "disabled", "no").lower() != "yes"
    # cluster
    cl = one("cluster")
    if cl is not None and _x(cl, "disabled", "yes").lower() == "no":
        key = _x(cl, "key")
        if key in _SAMPLE_CLUSTER_KEYS or len(key) < 32:
            findings.append(finding("WAZ-100", fname, _line_of(text, "<cluster>"), f"key length {len(key)}"))
    return {"component": "wazuh", "files": [fname], "findings": findings, "facts": facts}
