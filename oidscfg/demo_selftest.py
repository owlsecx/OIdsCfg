from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import shutil
import tempfile
import time

from .colour_design_system import color
from .discovery import build_report, discover, run_scan
from .finding_model import SEVERITIES, sev_label
from .rule_catalog import RULES
from .scoring import grade_color
from .snort import analyze_snort
from .ui_primitives import err, info, ok, print_header, section
from .zeek import analyze_zeek

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST FIXTURES
# ═══════════════════════════════════════════════════════════════


_WEAK_SURICATA = """%YAML 1.1
---
vars:
  address-groups: {HOME_NET: "any", EXTERNAL_NET: "any"}
default-rule-path: rules
rule-files: [suricata.rules, missing-local.rules]
threshold-file: rules/threshold.config
detect: {profile: low}
app-layer:
  protocols:
    tls: {enabled: no}
    http:
      enabled: yes
      libhtp:
        default-config: {request-body-limit: 2kb, response-body-limit: 2kb}
    dns:
      tcp: {enabled: no}
      udp: {enabled: no}
    smb: {enabled: no}
    ssh: {enabled: detection-only}
stream:
  memcap: 8mb
  checksum-validation: no
  midstream: true
  reassembly: {memcap: 16mb, depth: 64kb}
outputs:
  - fast: {enabled: yes, filename: fast.log}
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - http:
            extended: yes
stats: {enabled: no}
capture: {disable-offloading: false}
af-packet:
  - interface: default
nfq: {mode: accept, fail-open: yes}
exception-policy: ignore
unix-command: {enabled: yes, filename: /tmp/suricata-command.socket}
"""

_WEAK_SURICATA2 = """vars:
  address-groups:
    HOME_NET: "[0.0.0.0/1,10.0.0.0/8]"
    EXTERNAL_NET: "!$HOME_NET"
rule-files: []
outputs:
  - eve-log:
      enabled: no
      filename: eve.json
run-as:
  user: root
unix-command:
  enabled: auto
  filename: /var/run/suricata/cmd.socket
"""

_BROKEN_SURICATA = "vars:\n  address-groups:\n    HOME_NET: [10.0.0.0/8]\n      bogus: indentation\n"

_WEAK_UPDATE = """sources:
  - http://rules.example.net/emerging.rules.tar.gz
disable:
  - re:.*
  - group:emerging-policy.rules
  - group:emerging-info.rules
  - group:emerging-scan.rules
"""

def _weak_rules() -> str:
    lines = ["# weak demo ruleset"]
    lines.append('alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER test"; '
                 'content:"/etc/passwd"; classtype:web-application-attack; sid:2000001; rev:2;)')
    lines.append('alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB duplicate"; '
                 'content:"cmd.exe"; classtype:web-application-attack; sid:2000001; rev:1;)')
    lines.append('drop tcp any any -> $HOME_NET 445 (msg:"LOCAL block smb"; flow:to_server; sid:1000001;)')
    lines.append('alert tcp any any -> any any (content:"x"; sid:1000002; rev:1;)')
    lines.append('alert udp any any -> any 53 (msg:"no sid"; content:"evil"; rev:1;)')
    lines.append('pass ip any any -> any any (msg:"LOCAL whitelist everything"; sid:1000003; rev:1;)')
    for i in range(30):
        lines.append(f'# alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT CVE-2024-{1000 + i} attempt"; '
                     f'content:"AAAA"; classtype:attempted-admin; sid:{2100000 + i}; rev:3;)')
    lines.append('# alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE CnC beacon"; '
                 'content:"beacon"; classtype:trojan-activity; sid:2200001; rev:1;)')
    return "\n".join(lines) + "\n"

_WEAK_THRESHOLD = """# global suppression (bad)
suppress gen_id 1, sig_id 2000001
suppress gen_id 1, sig_id 2000002, track by_src, ip 10.0.0.5
"""

_WEAK_SNORT2 = """# weak snort.conf
ipvar HOME_NET any
ipvar EXTERNAL_NET any
var RULE_PATH ../rules
config checksum_mode: none
config disable_decode_alerts
# preprocessor frag3_global: max_frags 65536
# preprocessor frag3_engine: policy windows
# preprocessor stream5_global: track_tcp yes
# include $RULE_PATH/local.rules
# include $RULE_PATH/exploit.rules
"""

_WEAK_SNORT2B = """ipvar HOME_NET [10.0.0.0/8]
ipvar EXTERNAL_NET !$HOME_NET
config checksum_mode: all
config set_uid: snort
preprocessor frag3_global: max_frags 65536
preprocessor frag3_engine: policy linux
preprocessor stream5_global: track_tcp yes
preprocessor stream5_tcp: policy linux
preprocessor http_inspect: global iis_unicode_map unicode.map 1252
preprocessor http_inspect_server: server default profile all ports { 80 8080 } \\
    server_flow_depth -1 client_flow_depth 300
preprocessor sfportscan: proto { all } scan_type { all } sense_level { low }
output unified2: filename snort.u2, limit 128
include $RULE_PATH/local.rules
# include $RULE_PATH/exploit.rules
# include $RULE_PATH/malware-cnc.rules
# include $RULE_PATH/server-webapp.rules
"""

_WEAK_SNORT3 = """-- weak snort.lua
HOME_NET = 'any'
EXTERNAL_NET = 'any'
include 'snort_defaults.lua'
stream = { }
stream_tcp = { }
-- stream_ip = { }
http_inspect = { response_depth = -1 }
network = { checksum_eval = 'none' }
--[[ alert_fast = { file = true } ]]
ips = { enable_builtin_rules = false, variables = default_variables }
"""

_WEAK_LOCAL_ZEEK = """# weak local.zeek
@load base/frameworks/software
@load frameworks/intel/seen
@unload base/protocols/smb
redef ignore_checksums = T;
redef Log::default_rotation_interval = 0secs;
event zeek_init() { Analyzer::disable_analyzer(Analyzer::ANALYZER_FTP); }
"""

_WEAK_NODE = "[zeek]\ntype=standalone\nhost=localhost\n"

_WEAK_ZEEKCTL = "LogRotationInterval = 0\nSpoolDir = /opt/zeek/spool\n"

_WEAK_OSSEC = """<ossec_config>
  <global><jsonout_output>no</jsonout_output><email_notification>yes</email_notification>
    <smtp_server>smtp.example.com</smtp_server><email_to>soc@example.com</email_to></global>
  <alerts><log_alert_level>8</log_alert_level></alerts>
  <remote><connection>syslog</connection><protocol>udp</protocol><allowed-ips>0.0.0.0/0</allowed-ips></remote>
  <remote><connection>syslog</connection><port>515</port><protocol>tcp</protocol></remote>
  <remote><connection>secure</connection><protocol>udp</protocol></remote>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <syscheck><disabled>no</disabled><frequency>86400</frequency>
    <directories check_all="yes">/etc,/usr/bin</directories></syscheck>
  <sca><enabled>no</enabled></sca>
  <auth><disabled>no</disabled><use_password>no</use_password></auth>
  <cluster><name>wazuh</name><key>abc123</key><disabled>no</disabled></cluster>
  <active-response><command>firewall-drop</command><location>local</location></active-response>
</ossec_config>
"""

_WEAK_OSSEC_B = """<?xml version="1.0"?>
<ossec_config>
  <client><server><address>10.0.0.1</address></server></client>
  <syscheck><disabled>yes</disabled></syscheck>
  <rootcheck><disabled>no</disabled></rootcheck>
  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>
  <wodle name="syscollector"><disabled>no</disabled></wodle>
</ossec_config>
"""

_BROKEN_OSSEC = "<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n</ossec_config>\n"

# ── hardened ────────────────────────────────────────────────────
_HARD_SURICATA = """%YAML 1.1
---
vars:
  address-groups: {HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]", EXTERNAL_NET: "!$HOME_NET"}
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules
detect: {profile: medium}
app-layer:
  protocols: {tls: {enabled: yes}, http: {enabled: yes}, dns: {tcp: {enabled: yes}}, smb: {enabled: yes}}
stream:
  memcap: 256mb
  checksum-validation: yes
  reassembly: {memcap: 512mb, depth: 1mb}
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      community-id: true
      types: [alert, http, dns, tls, files, smb, flow]
stats: {enabled: yes, interval: 8}
capture: {disable-offloading: true}
af-packet:
  - interface: eth1
    cluster-id: 99
run-as: {user: suricata, group: suricata}
unix-command: {enabled: auto, filename: /var/run/suricata/suricata-command.socket}
"""

_HARD_UPDATE = "sources:\n  - https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz\n"

def _hard_rules() -> str:
    return "\n".join(['alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"OWL WEB path traversal"; '
        'content:"../"; http_uri; classtype:web-application-attack; sid:1000101; rev:1;)',
        'alert dns $HOME_NET any -> any any (msg:"OWL DNS suspicious TLD"; dns.query; '
        'content:".zip"; endswith; classtype:bad-unknown; sid:1000102; rev:1;)',
        'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"OWL TLS self-signed CN"; '
        'tls.cert_subject; content:"CN=localhost"; classtype:trojan-activity; sid:1000103; rev:2;)',]) + "\n"

_HARD_SNORT2 = """ipvar HOME_NET [10.0.0.0/8,192.168.0.0/16]
ipvar EXTERNAL_NET !$HOME_NET
var RULE_PATH /etc/snort/rules
config checksum_mode: all
config set_uid: snort
config set_gid: snort
preprocessor frag3_global: max_frags 65536
preprocessor frag3_engine: policy windows detect_anomalies
preprocessor stream5_global: track_tcp yes, track_udp yes
preprocessor stream5_tcp: policy windows, ports both all
preprocessor http_inspect: global iis_unicode_map unicode.map 1252
preprocessor http_inspect_server: server default profile all server_flow_depth 0
preprocessor sfportscan: proto { all } scan_type { all } sense_level { medium }
output unified2: filename snort.u2, limit 128
output alert_syslog: LOG_AUTH LOG_ALERT
include $RULE_PATH/local.rules
include $RULE_PATH/snort.rules
"""

_HARD_SNORT3 = """HOME_NET = '[10.0.0.0/8]'
EXTERNAL_NET = '!$HOME_NET'
stream = { }
stream_ip = { }
stream_tcp = { policy = 'windows' }
http_inspect = { }
port_scan = { }
network = { checksum_eval = 'all' }
process = { set_uid = 'snort', set_gid = 'snort' }
alert_json = { file = true }
ips = { enable_builtin_rules = true, include = RULE_PATH .. '/snort.rules' }
"""

_HARD_LOCAL_ZEEK = """@load tuning/defaults
@load misc/scan
@load misc/detect-traceroute
@load frameworks/software/vulnerable
@load protocols/ssl/validate-certs
@load protocols/ssl/log-hostcerts-only
@load protocols/ssh/detect-bruteforcing
@load protocols/http/detect-sqli
@load protocols/dns/detect-external-names
@load protocols/ftp/detect
@load frameworks/files/hash-all-files
@load frameworks/files/detect-MHR
@load frameworks/intel/seen
@load frameworks/intel/do_notice
@load policy/tuning/json-logs.zeek
@load policy/protocols/conn/community-id-logging
redef Intel::read_files += { "/opt/zeek/intel/owl.dat" };
hook Notice::policy(n: Notice::Info) { if ( n$note == SSL::Invalid_Server_Cert ) add n$actions[Notice::ACTION_ALARM]; }
"""

_HARD_NODE = "[zeek]\ntype=standalone\nhost=localhost\ninterface=af_packet::eth1\n"

_HARD_NETWORKS = "10.0.0.0/8          Private IP space\n192.168.0.0/16      Private IP space\n"

_HARD_ZEEKCTL = "LogRotationInterval = 3600\nLogExpireInterval = 30day\n"

_HARD_OSSEC = """<ossec_config>
  <global><jsonout_output>yes</jsonout_output><email_notification>yes</email_notification>
    <smtp_server>localhost</smtp_server><white_list>127.0.0.1</white_list><white_list>10.0.0.1</white_list></global>
  <alerts><log_alert_level>3</log_alert_level></alerts>
  <remote><connection>secure</connection><port>1514</port><protocol>tcp</protocol></remote>
  <remote><connection>syslog</connection><protocol>tcp</protocol><allowed-ips>10.0.5.0/24</allowed-ips></remote>
  <rootcheck><disabled>no</disabled><frequency>43200</frequency></rootcheck>
  <syscheck><disabled>no</disabled><frequency>21600</frequency>
    <directories realtime="yes" check_all="yes">/etc,/usr/bin,/usr/sbin</directories>
    <directories whodata="yes">/var/www</directories></syscheck>
  <sca><enabled>yes</enabled></sca>
  <wodle name="syscollector"><disabled>no</disabled></wodle>
  <vulnerability-detection><enabled>yes</enabled></vulnerability-detection>
  <auth><disabled>no</disabled><use_password>yes</use_password><ssl_agent_ca>/var/ossec/etc/rootCA.pem</ssl_agent_ca></auth>
  <localfile><log_format>journald</log_format><location>journald</location></localfile>
  <localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile>
  <active-response><command>firewall-drop</command><location>local</location><timeout>600</timeout></active-response>
</ossec_config>
"""

# Rules the weak lab MUST trigger (anything missing → exit 3)
DEMO_EXPECTED: List[str] = [r for r in RULES if r not in ("SUR-051",)]  # every check except info-only SUR-051

def _w(path: Path, text: str, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)

def build_demo_lab(base: Path) -> Tuple[Path, Path]:
    weak, hard = base / "weak", base / "hardened"
    # weak
    _w(weak / "etc/suricata/suricata.yaml", _WEAK_SURICATA)
    _w(weak / "etc/suricata/update.yaml", _WEAK_UPDATE)
    _w(weak / "etc/suricata/rules/suricata.rules", _weak_rules())
    _w(weak / "etc/suricata/rules/threshold.config", _WEAK_THRESHOLD)
    old = time.time() - 120 * 86400
    os.utime(weak / "etc/suricata/rules/suricata.rules", (old, old))
    _w(weak / "etc/suricata-sensor2/suricata.yaml", _WEAK_SURICATA2)
    _w(weak / "var/run/suricata/cmd.socket", "", 0o666)
    _w(weak / "etc/suricata-broken/suricata.yaml", _BROKEN_SURICATA)
    _w(weak / "opt/custom-rules/empty.rules", "# alert tcp any any -> any any (msg:\"x\"; sid:1; rev:1;)\n"
       "# all disabled\n")
    _w(weak / "etc/snort/snort.conf", _WEAK_SNORT2)
    _w(weak / "etc/snort-dmz/snort.conf", _WEAK_SNORT2B)
    _w(weak / "etc/snort3/snort.lua", _WEAK_SNORT3)
    _w(weak / "opt/zeek/share/zeek/site/local.zeek", _WEAK_LOCAL_ZEEK)
    _w(weak / "opt/zeek/etc/node.cfg", _WEAK_NODE)
    _w(weak / "opt/zeek/etc/networks.cfg", "# no networks defined\n")
    _w(weak / "opt/zeek/etc/zeekctl.cfg", _WEAK_ZEEKCTL)
    _w(weak / "srv/zeek-lab/site/local.zeek", "@load base/frameworks/software\n")
    _w(weak / "var/ossec/etc/ossec.conf", _WEAK_OSSEC)
    _w(weak / "srv/agent/ossec/ossec.conf", _WEAK_OSSEC_B)
    _w(weak / "srv/broken/ossec/ossec.conf", _BROKEN_OSSEC)
    # hardened
    _w(hard / "etc/suricata/suricata.yaml", _HARD_SURICATA)
    _w(hard / "etc/suricata/update.yaml", _HARD_UPDATE)
    _w(hard / "var/lib/suricata/rules/suricata.rules", _hard_rules())
    _w(hard / "etc/snort/snort.conf", _HARD_SNORT2)
    _w(hard / "etc/snort3/snort.lua", _HARD_SNORT3)
    _w(hard / "opt/zeek/share/zeek/site/local.zeek", _HARD_LOCAL_ZEEK)
    _w(hard / "opt/zeek/etc/node.cfg", _HARD_NODE)
    _w(hard / "opt/zeek/etc/networks.cfg", _HARD_NETWORKS)
    _w(hard / "opt/zeek/etc/zeekctl.cfg", _HARD_ZEEKCTL)
    _w(hard / "var/ossec/etc/ossec.conf", _HARD_OSSEC)
    return weak, hard

def scan_root(root: Path, progress: bool = False) -> Dict[str, Any]:
    found = discover(root)
    return run_scan(found, root=root, progress=progress)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oidscfg-demo-"))
    rc = 0
    try:
        weak, hard = build_demo_lab(tmp)
        wrep = scan_root(weak)
        # explicit-path edge cases (unreadable / absent inputs)
        extra = [analyze_snort(weak / "etc/snort/does-not-exist.conf", weak), analyze_zeek({}, weak)]
        wrep = build_report(wrep["results"] + extra, weak)
        hrep = scan_root(hard)
        fired = {f["rule"] for f in wrep["findings"]}
        missing = [r for r in DEMO_EXPECTED if r not in fired]
        hsev = {s: 0 for s in SEVERITIES}
        for f in hrep["findings"]:
            hsev[f["severity"]] += 1
        if verbose:
            print_header("OIdsCfg self-test (--demo)")
            info(f"Temporary lab: {tmp}")
            section("Weak lab")
            info(f"{len(wrep['results'])} component result(s), {len(wrep['findings'])} finding(s), "
                 f"{len(fired)} distinct rule(s)")
            print(f"  │ score {wrep['score']['score']}  grade "
                  + color(wrep["score"]["grade"], grade_color(wrep["score"]["grade"])))
            if missing:
                err(f"Expected detections NOT raised ({len(missing)}): {', '.join(missing)}")
            else:
                ok(f"All {len(DEMO_EXPECTED)} expected detections raised.")
            if wrep["coverage"]["blind_spots"]:
                info("Weak blind spots: " + ", ".join(wrep["coverage"]["blind_spots"]))
            section("Hardened lab")
            info(f"{len(hrep['results'])} component result(s), {len(hrep['findings'])} finding(s)")
            print(f"  │ score {hrep['score']['score']}  grade "
                  + color(hrep["score"]["grade"], grade_color(hrep["score"]["grade"])))
            for f in hrep["findings"]:
                print(f"  │ {sev_label(f['severity'])} {f['rule']} {f['title']} ({f['file']})")
        bad_hard = hsev["critical"] + hsev["high"] + hsev["medium"]
        if missing:
            rc = 3
        elif bad_hard:
            if verbose:
                err(f"Hardened lab produced {bad_hard} medium+ finding(s) — expected none.")
            rc = 3
        elif verbose:
            ok("Hardened lab is clean of medium+ findings " f"(low={hsev['low']}, info={hsev['info']}).")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info("Temporary lab removed.")
    return rc
