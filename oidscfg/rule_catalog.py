from __future__ import annotations

from typing import Any, Dict, List, Optional

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOG — every check OIdsCfg can raise
# ═══════════════════════════════════════════════════════════════


ATTACK_NAMES: Dict[str, str] = {"T1562": "Impair Defenses", "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1562.006": "Impair Defenses: Indicator Blocking", "T1070": "Indicator Removal",
    "T1070.002": "Indicator Removal: Clear Linux or Mac System Logs", "T1071": "Application Layer Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols", "T1071.004": "Application Layer Protocol: DNS",
    "T1573": "Encrypted Channel", "T1048": "Exfiltration Over Alternative Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares", "T1105": "Ingress Tool Transfer",
    "T1557": "Adversary-in-the-Middle", "T1205": "Traffic Signaling",
    "T1027": "Obfuscated Files or Information", "T1046": "Network Service Discovery",
    "T1110": "Brute Force", "T1078": "Valid Accounts",
    "T1068": "Exploitation for Privilege Escalation", "T1190": "Exploit Public-Facing Application",
    "T1195": "Supply Chain Compromise", "T1499": "Endpoint Denial of Service",
    "T1565": "Data Manipulation", "T1014": "Rootkit", "T1036": "Masquerading",
    "T1040": "Network Sniffing", "T1203": "Exploitation for Client Execution",}

D3FEND_NAMES: Dict[str, str] = {"D3-NTA": "Network Traffic Analysis", "D3-PMAD": "Protocol Metadata Anomaly Detection",
    "D3-DNSTA": "DNS Traffic Analysis", "D3-CA": "Certificate Analysis", "D3-FA": "File Analysis",
    "D3-FH": "File Hashing", "D3-SFA": "System File Analysis", "D3-PM": "Platform Monitoring",
    "D3-SWI": "Software Inventory", "D3-CH": "Credential Hardening", "D3-MENCR": "Message Encryption",
    "D3-ITF": "Inbound Traffic Filtering", "D3-NI": "Network Isolation",
    "D3-IPCTA": "IP-based Cryptographic Traffic Analysis", "D3-RTSD": "Remote Terminal Session Detection",
    "D3-ANCI": "Authentication Cache Invalidation", "D3-SU": "Software Update",
    "D3-ACH": "Application Configuration Hardening", "D3-UAP": "User Account Permissions",
    "D3-LFP": "Local File Permissions",}

RULES: Dict[str, Dict[str, Any]] = {}

def _R(rid: str, comp: str, sev: str, title: str, attack: List[str], d3f: List[str],
       telemetry: str, detail: str, fix: str) -> None:
    RULES[rid] = {"id": rid, "component": comp, "severity": sev, "title": title,
        "attack": attack, "d3fend": d3f, "telemetry": telemetry, "detail": detail, "fix": fix,}

# ── Suricata ────────────────────────────────────────────────────
_R("SUR-000", "suricata", "high", "suricata.yaml could not be parsed", ["T1562.001"], ["D3-ACH"], "network-alerts",
   "The configuration could not be read as YAML. Suricata will refuse to start or fall back to defaults.",
   "Validate with: suricata -T -c /etc/suricata/suricata.yaml -v")
_R("SUR-001", "suricata", "critical", "HOME_NET is 'any'", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "With HOME_NET=any, every directional signature ($EXTERNAL_NET -> $HOME_NET) collapses; most rule sets "
   "assume EXTERNAL_NET=!$HOME_NET, which becomes an empty set, silently disabling inbound/outbound rules.",
   "Set vars.address-groups.HOME_NET to your real internal prefixes, e.g. \"[10.0.0.0/8,192.168.0.0/16]\".")
_R("SUR-002", "suricata", "medium", "HOME_NET is overly broad", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "A HOME_NET containing a very short prefix (/0–/7) or a public range treats attacker space as 'home', "
   "breaking direction-aware signatures and threshold tracking.",
   "Restrict HOME_NET to the RFC1918 / owned prefixes actually monitored.")
_R("SUR-003", "suricata", "medium", "EXTERNAL_NET is not !$HOME_NET", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "EXTERNAL_NET is missing or equals HOME_NET, so rules written for external sources never match (or match everything, flooding analysts).",
   "Set vars.address-groups.EXTERNAL_NET: \"!$HOME_NET\" (or 'any' consciously for east-west coverage).")
_R("SUR-010", "suricata", "critical", "No rule files loaded", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "rule-files is empty or missing: the engine parses traffic but raises no signature alerts at all.",
   "Add rule-files: [suricata.rules] and run suricata-update; verify with 'suricata -T'.")
_R("SUR-011", "suricata", "high", "Referenced rule file not found", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "A file listed in rule-files does not exist under default-rule-path; Suricata logs a warning and continues without those signatures.",
   "Fix default-rule-path or the file name; run suricata-update to regenerate suricata.rules.")
_R("SUR-020", "suricata", "high", "App-layer parser disabled", ["T1071", "T1562.001"], ["D3-PMAD", "D3-NTA"], "app-layer",
   "Disabling an application-layer parser (tls/http/dns/smb/ssh/smtp...) removes protocol keywords, "
   "app-layer events and EVE metadata for that protocol — C2 and lateral movement over it become invisible.",
   "Set app-layer.protocols.<proto>.enabled: yes (or 'detection-only' if logging cost is a concern).")
_R("SUR-021", "suricata", "low", "App-layer parser in detection-only mode", ["T1562.006"], ["D3-PMAD"], "app-layer",
   "detection-only keeps signatures working but suppresses protocol logging, leaving no metadata for hunting.",
   "Use enabled: yes and filter what you ship from EVE instead.")
_R("SUR-030", "suricata", "high", "Stream reassembly depth too low", ["T1027", "T1562.001"], ["D3-NTA"], "network-alerts",
   "stream.reassembly.depth bounds how much of each TCP stream is inspected. A small depth lets attackers "
   "pad sessions and deliver payloads beyond the inspected window (classic IDS evasion).",
   "Use depth >= 1mb (Suricata default) or 0 (unlimited) on sensors with sufficient memory.")
_R("SUR-031", "suricata", "medium", "Stream memcap too low", ["T1499", "T1562.001"], ["D3-NTA"], "network-alerts",
   "When stream.memcap is exhausted new sessions are not tracked; an attacker can flood sessions to blind the sensor.",
   "Raise stream.memcap (>= 64mb; size by concurrent flows) and alert on stats tcp.ssn_memcap_drop.")
_R("SUR-032", "suricata", "medium", "Reassembly memcap too low", ["T1499", "T1027"], ["D3-NTA"], "network-alerts",
   "stream.reassembly.memcap exhaustion stops reassembly: content matches spanning segments are missed.",
   "Raise stream.reassembly.memcap (>= 128mb) and monitor tcp.reassembly_memuse.")
_R("SUR-033", "suricata", "medium", "TCP checksum validation disabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "With checksum-validation: no the engine accepts segments the end host would drop, enabling insertion attacks that poison reassembly (Ptacek/Newsham evasion).",
   "Set stream.checksum-validation: yes and fix NIC offloading (ethtool -K <if> rx off tx off gro off lro off).")
_R("SUR-034", "suricata", "low", "HTTP body inspection limit very small", ["T1027", "T1071.001"], ["D3-FA"], "files",
   "libhtp request/response-body-limit below 16kb lets malicious bodies fall outside inspection.",
   "Use request-body-limit/response-body-limit >= 100kb (default) or larger for file extraction.")
_R("SUR-035", "suricata", "low", "Midstream session pickup enabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "stream.midstream: true accepts sessions without a handshake, aiding state-confusion evasion in IDS mode.",
   "Leave midstream: false unless the sensor sees asymmetric traffic by design.")
_R("SUR-040", "suricata", "critical", "EVE JSON output missing or disabled", ["T1562.006"], ["D3-NTA"], "network-alerts",
   "No enabled eve-log output: alerts and protocol metadata never reach the SIEM.",
   "Enable outputs: - eve-log: {enabled: yes, filetype: regular, filename: eve.json, types: [alert, ...]}.")
_R("SUR-041", "suricata", "high", "EVE log does not emit alerts", ["T1562.006"], ["D3-NTA"], "network-alerts",
   "eve-log is enabled but 'alert' is not among its types — signatures fire into the void.",
   "Add '- alert' (with metadata: yes) to eve-log types.")
_R("SUR-042", "suricata", "medium", "EVE log missing key telemetry type",
   ["T1562.006", "T1071"], ["D3-PMAD", "D3-DNSTA"], "app-layer",
   "eve-log lacks one of dns / tls / http / files / flow event types, leaving hunting blind for that protocol.",
   "Add the missing types to outputs.eve-log.types.")
_R("SUR-043", "suricata", "low", "Engine stats disabled", ["T1562.006"], ["D3-PM"], "sensor-health",
   "Without stats (globally or in EVE) packet drops and memcap hits — the signs of a blinded sensor — go unnoticed.",
   "Enable stats: {enabled: yes, interval: 8} and the eve-log 'stats' type.")
_R("SUR-044", "suricata", "low", "Community ID not enabled", ["T1562.006"], ["D3-NTA"], "network-alerts",
   "community-id lets you pivot between Suricata, Zeek and EDR flow records; without it correlation is manual.",
   "Set outputs.eve-log.community-id: true (and Zeek community-id logging).")
_R("SUR-050", "suricata", "high", "Drop rules present but engine not inline", ["T1562.001"], ["D3-ITF"], "prevention",
   "Rules use the 'drop'/'reject' action but no inline capture (nfq, af-packet copy-mode ips, ipfw) is "
   "configured: drops are logged as alerts and the traffic still passes — a false sense of prevention.",
   "Deploy inline (af-packet copy-mode: ips with copy-iface, or nfq) or convert expectations to IDS.")
_R("SUR-051", "suricata", "info", "Inline mode configured but no drop rules", [], ["D3-ITF"], "prevention",
   "The sensor runs inline yet no signature has a drop/reject action; it behaves as an expensive IDS.",
   "Use suricata-update drop.conf to convert high-confidence rules to drop.")
_R("SUR-052", "suricata", "medium", "NFQ fail-open enabled", ["T1499", "T1562.001"], ["D3-ITF"], "prevention",
   "nfq.fail-open: yes accepts packets unseen when the queue is full; flooding the sensor bypasses inspection.",
   "Set nfq.fail-open: no (fail-closed) if availability policy allows, and monitor queue drops.")
_R("SUR-053", "suricata", "low", "Exception policy ignores errors", ["T1027"], ["D3-NTA"], "network-alerts",
   "exception-policy 'ignore' keeps forwarding/inspecting flows after memcap or parse errors without notice.",
   "Use exception-policy: auto (drop-flow inline) and alert on exception counters.")
_R("SUR-054", "suricata", "low", "No capture interface defined", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "af-packet/pcap section only contains 'default' — the sensor may listen on no or the wrong interface.",
   "Declare - interface: <span-port> explicitly in af-packet.")
_R("SUR-055", "suricata", "low", "NIC offloading not disabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "capture.disable-offloading: false keeps GRO/LRO, producing super-packets that defeat reassembly limits.",
   "Set capture.disable-offloading: true.")
_R("SUR-060", "suricata", "medium", "unix-command socket in world-writable location",
   ["T1562.001"], ["D3-LFP"], "sensor-health",
   "The unix-command socket allows ruleset reloads, shutdown and iface changes. In /tmp or a world-writable "
   "directory any local user can control or kill the sensor.",
   "Place it in /var/run/suricata/ (0750, suricata group) or disable unix-command if not used.")
_R("SUR-061", "suricata", "high", "unix-command socket file is world-writable", ["T1562.001"], ["D3-LFP"], "sensor-health",
   "The socket file itself grants write to others: any local user can issue 'shutdown' or 'ruleset-reload'.",
   "chmod 0660 the socket and restrict its directory.")
_R("SUR-070", "suricata", "medium", "Suricata runs as root", ["T1068"], ["D3-UAP"], "sensor-health",
   "No run-as user (or run-as root): a parser exploit on attacker-controlled traffic yields root on the sensor.",
   "Set run-as: {user: suricata, group: suricata} (or --user/--group in the unit file).")
_R("SUR-080", "suricata", "high", "Rule update source over plaintext HTTP", ["T1195", "T1557"], ["D3-SU"], "network-alerts",
   "update.yaml pulls a ruleset over http://; a network attacker can inject or blank out signatures.",
   "Use https:// sources only (suricata-update verifies TLS).")
_R("SUR-081", "suricata", "medium", "Rule files are stale", ["T1562.001"], ["D3-SU"], "network-alerts",
   "The loaded rule files have not been updated within the staleness window; new threats are not covered.",
   "Schedule 'suricata-update && suricatasc -c reload-rules' daily.")
_R("SUR-082", "suricata", "low", "update.yaml disables many rules", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "disable.conf / update.yaml disables whole groups (re: or group:) — check this is intentional tuning.",
   "Prefer targeted 'sid' disables and threshold/suppress over category-wide disables.")
_R("SUR-090", "suricata", "low", "Detect profile set to low", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "detect.profile: low groups signatures coarsely; under load more rules are evaluated per packet and drops rise.",
   "Use detect.profile: medium or high on adequately sized sensors.")

# ── Rule-set sanity ─────────────────────────────────────────────
_R("RUL-001", "rules", "high", "Duplicate signature IDs", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "Two signatures share a sid: the engine loads only one (or refuses), so one detection is silently lost.",
   "Renumber local rules into the 1000000–1999999 local range and keep sids unique.")
_R("RUL-002", "rules", "low", "Signatures lacking classtype", [], ["D3-NTA"], "network-alerts",
   "Without classtype, alerts get default priority and cannot be triaged or routed by category.",
   "Add classtype:<type>; (see classification.config) to each rule.")
_R("RUL-003", "rules", "low", "Signatures lacking rev", [], ["D3-NTA"], "network-alerts",
   "rev is needed to track signature changes and for suricata-update / SIEM deduplication.",
   "Add rev:1; and bump on every change.")
_R("RUL-004", "rules", "high", "Signatures lacking sid", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "A signature without sid fails to load; the detection does not exist.", "Add a unique sid:<n>; to each rule.")
_R("RUL-005", "rules", "medium", "Critical signatures disabled", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "Commented-out rules in high-value categories (exploit, malware/CnC, trojan, web-shell, ransomware, "
   "attempted-admin) reduce coverage of the most damaging activity.",
   "Review disabled rules; re-enable or document each exception in disable.conf.")
_R("RUL-006", "rules", "high", "Most of the rule set is disabled", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "More than 80 % of parsed signatures are commented out — the sensor is close to signature-blind.",
   "Re-baseline: enable the vendor default policy and tune by sid.")
_R("RUL-007", "rules", "high", "Broad pass rule whitelists traffic",
   ["T1562.001", "T1562.004"], ["D3-NTA"], "network-alerts",
   "A 'pass' rule with any/any endpoints stops inspection for all matching flows — a perfect evasion path.",
   "Scope pass rules to specific hosts, ports and content, or use suppress for alert noise.")
_R("RUL-008", "rules", "critical", "Rule directory contains no signatures", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "No enabled signatures were found in the rule directory.",
   "Populate rules with suricata-update / PulledPork and verify paths.")
_R("RUL-009", "rules", "medium", "Global suppression in threshold.config", ["T1562.006"], ["D3-NTA"], "network-alerts",
   "A suppress entry without a track/ip qualifier (or sig_id 0) mutes a signature for every host.",
   "Add 'track by_src, ip <addr>' to suppressions; never suppress gen_id 1 sig_id 0.")
_R("RUL-010", "rules", "low", "Signatures missing msg", [], ["D3-NTA"], "network-alerts",
   "Rules without msg produce unreadable alerts.", "Add msg:\"...\"; to each rule.")

# ── Snort 2 / 3 ─────────────────────────────────────────────────
_R("SNR-001", "snort", "critical", "Snort HOME_NET is 'any'", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "ipvar HOME_NET any (Snort 2) or HOME_NET = 'any' (Snort 3) neutralises direction-aware rules.",
   "ipvar HOME_NET [10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] — or the exact owned prefixes.")
_R("SNR-002", "snort", "low", "Snort EXTERNAL_NET is 'any'", [], ["D3-NTA"], "network-alerts",
   "EXTERNAL_NET any increases noise and hides real inbound attacks among internal chatter.",
   "ipvar EXTERNAL_NET !$HOME_NET")
_R("SNR-010", "snort", "high", "IP defragmentation preprocessor disabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "Without frag3 (Snort 2) / stream_ip (Snort 3) fragmented payloads are matched per-fragment — trivial evasion.",
   "Enable preprocessor frag3_global + frag3_engine policy <os> / stream_ip = { }.")
_R("SNR-011", "snort", "high", "TCP stream reassembly preprocessor disabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "Without stream5 (Snort 2) / stream_tcp (Snort 3) segmented payloads evade content matching.",
   "Enable preprocessor stream5_global / stream5_tcp or stream = { } and stream_tcp = { }.")
_R("SNR-012", "snort", "high", "HTTP inspection preprocessor disabled", ["T1071.001", "T1190"], ["D3-PMAD"], "app-layer",
   "Without http_inspect URIs are not normalised — encoding tricks (%u, double-encoding) evade web rules.",
   "Enable preprocessor http_inspect / http_inspect_server or http_inspect = { }.")
_R("SNR-013", "snort", "low", "Port-scan detection not configured", ["T1046"], ["D3-NTA"], "network-alerts",
   "sfportscan (Snort 2) / port_scan (Snort 3) is absent: reconnaissance is not detected.",
   "Enable preprocessor sfportscan: proto { all } scan_type { all } sense_level { medium }.")
_R("SNR-014", "snort", "medium", "HTTP server responses not inspected", ["T1203", "T1105"], ["D3-FA"], "files",
   "server_flow_depth/flow_depth -1 skips server responses: drive-by and tool downloads are missed.",
   "Set server_flow_depth 0 (unlimited) or >= 65535.")
_R("SNR-020", "snort", "medium", "Checksum verification disabled", ["T1027"], ["D3-NTA"], "network-alerts",
   "config checksum_mode: none / checksum_eval = 'none' accepts packets hosts would drop (insertion evasion).",
   "config checksum_mode: all (Snort 2) / network = { checksum_eval = 'all' } (Snort 3).")
_R("SNR-030", "snort", "high", "No Snort output plugin configured", ["T1562.006"], ["D3-NTA"], "network-alerts",
   "No output (unified2, alert_fast, alert_syslog, alert_json, alert_csv) — alerts are not durably recorded.",
   "output unified2: filename snort.u2, limit 128  /  alert_json = { file = true }.")
_R("SNR-040", "snort", "critical", "No Snort rules included", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "No active 'include $RULE_PATH/...' (Snort 2) or ips.rules/include (Snort 3): the engine only decodes.",
   "Include rule files or enable ips = { enable_builtin_rules = true, include = RULE_PATH .. '/snort.rules' }.")
_R("SNR-041", "snort", "medium", "Many rule includes commented out", ["T1562.001"], ["D3-NTA"], "network-alerts",
   "Over half of the include lines for rule files are commented out.",
   "Re-enable the rule categories relevant to your environment.")
_R("SNR-050", "snort", "low", "Snort does not drop privileges", ["T1068"], ["D3-UAP"], "sensor-health",
   "No config set_uid/set_gid: Snort keeps root after opening the interface.",
   "config set_uid: snort / config set_gid: snort (or -u/-g flags).")
_R("SNR-051", "snort", "low", "Decoder/preprocessor alerts disabled", ["T1027"], ["D3-PMAD"], "network-alerts",
   "config disable_decode_alerts / disable_tcpopt_alerts hides malformed-packet evasion attempts.",
   "Remove disable_*_alerts lines; tune individual GID:SID instead.")
_R("SNR-000", "snort", "high", "Snort configuration unreadable", ["T1562.001"], ["D3-ACH"], "network-alerts",
   "The Snort configuration file could not be read.", "Check path and permissions; validate with snort -T -c <file>.")

# ── Zeek ────────────────────────────────────────────────────────
_R("ZEK-000", "zeek", "high", "local.zeek site policy not found", ["T1562.001"], ["D3-NTA"], "nsm-logs",
   "No local.zeek/local.bro was found; only base scripts run and no detection policy is loaded.",
   "Create share/zeek/site/local.zeek from the distribution template.")
_R("ZEK-001", "zeek", "medium", "SSL certificate validation not loaded", ["T1557", "T1573"], ["D3-CA"], "tls",
   "policy/protocols/ssl/validate-certs is not loaded: invalid, self-signed and expired certs (C2, AiTM) are not flagged.",
   "@load protocols/ssl/validate-certs (and protocols/ssl/log-hostcerts-only).")
_R("ZEK-002", "zeek", "low", "No notice policy configured", ["T1562.006"], ["D3-NTA"], "nsm-logs",
   "No Notice:: redefs, hooks or notice policy scripts: notices are only logged, never alarmed or escalated.",
   "Add a Notice::policy hook or redef Notice::emailed_types / alarmed_types for key notices.")
_R("ZEK-003", "zeek", "medium", "Intel framework not loaded", ["T1071", "T1105"], ["D3-NTA", "D3-DNSTA"], "intel",
   "frameworks/intel/seen is not loaded: threat-intel indicators in traffic are never matched.",
   "@load frameworks/intel/seen and @load frameworks/intel/do_notice.")
_R("ZEK-004", "zeek", "medium", "Intel framework loaded without feeds", ["T1071"], ["D3-NTA"], "intel",
   "Intel::read_files is never set, so the framework has no indicators to match.",
   "redef Intel::read_files += { \"/opt/zeek/intel/feed.dat\" };")
_R("ZEK-005", "zeek", "medium", "Log rotation disabled", ["T1070.002", "T1499"], ["D3-PM"], "nsm-logs",
   "LogRotationInterval = 0 / Log::default_rotation_interval = 0: logs grow without bound, disks fill and logging stops, or operators delete live logs.",
   "LogRotationInterval = 3600 and LogExpireInterval = 30day in zeekctl.cfg.")
_R("ZEK-006", "zeek", "high", "networks.cfg empty or missing", ["T1562.001"], ["D3-NTA"], "nsm-logs",
   "Site::local_nets is empty: conn.log local_orig/local_resp, scan detection and many policies cannot tell inside from outside.",
   "List internal CIDRs in networks.cfg (e.g. '10.0.0.0/8  Private').")
_R("ZEK-007", "zeek", "medium", "node.cfg has no capture interface", ["T1562.001"], ["D3-NTA"], "nsm-logs",
   "No worker/standalone node defines interface=; Zeek will not sniff any traffic.",
   "Add interface=af_packet::eth1 (or eth1) to the standalone/worker node.")
_R("ZEK-008", "zeek", "low", "Recommended detection scripts missing", ["T1046", "T1110", "T1190"], ["D3-NTA"], "nsm-logs",
   "Common detection policies (scan, SSH brute-force, SQLi, file hashing, MHR lookup, traceroute) are not loaded.",
   "@load misc/scan, protocols/ssh/detect-bruteforcing, protocols/http/detect-sqli, frameworks/files/hash-all-files.")
_R("ZEK-009", "zeek", "info", "JSON logging not enabled", [], ["D3-NTA"], "nsm-logs",
   "TSV logs are harder to ingest reliably; most SIEM pipelines expect JSON.", "@load policy/tuning/json-logs.zeek")
_R("ZEK-010", "zeek", "medium", "Checksums ignored", ["T1027"], ["D3-NTA"], "nsm-logs",
   "redef ignore_checksums = T makes Zeek accept packets that endpoints drop (insertion evasion). Only acceptable "
   "with offloading proven.", "Remove the redef and disable NIC checksum offloading instead.")
_R("ZEK-011", "zeek", "high", "Protocol analyzer unloaded or disabled", ["T1071", "T1562.001"], ["D3-PMAD"], "app-layer",
   "@unload of base/protocols/* or Analyzer::disable_analyzer() removes a protocol's logs and detections.",
   "Remove the @unload / disable_analyzer call; filter logs downstream instead.")
_R("ZEK-012", "zeek", "low", "Community ID logging not enabled", [], ["D3-NTA"], "nsm-logs",
   "Without community-id in conn.log cross-tool flow correlation is manual.",
   "@load policy/protocols/conn/community-id-logging")
_R("ZEK-013", "zeek", "low", "Log expiry not configured", ["T1070.002"], ["D3-PM"], "nsm-logs",
   "zeekctl.cfg sets no LogExpireInterval / LogDir, so retention is undefined.",
   "LogExpireInterval = 30day (or ship to SIEM with defined retention).")

# ── Wazuh / OSSEC ───────────────────────────────────────────────
_R("WAZ-000", "wazuh", "high", "ossec.conf could not be parsed", ["T1562.001"], ["D3-ACH"], "hids",
   "The XML could not be parsed; wazuh-control will fail to start the affected modules.",
   "Validate with /var/ossec/bin/wazuh-control check or xmllint.")
_R("WAZ-001", "wazuh", "high", "File integrity monitoring disabled",
   ["T1565", "T1036", "T1562.001"], ["D3-SFA", "D3-FH"], "fim",
   "<syscheck> is missing, disabled, or monitors no directories: tampering with binaries and configs is not detected.",
   "<syscheck><disabled>no</disabled><directories realtime=\"yes\" check_all=\"yes\">/etc,/usr/bin,/usr/sbin</directories></syscheck>")
_R("WAZ-002", "wazuh", "medium", "Syscheck scan frequency too long", ["T1565"], ["D3-SFA"], "fim",
   "A frequency above 12h gives an attacker a long window to modify and restore files undetected.",
   "<frequency>43200</frequency> or less, plus realtime/whodata on critical paths.")
_R("WAZ-003", "wazuh", "medium", "No realtime/whodata FIM", ["T1565", "T1070"], ["D3-SFA"], "fim",
   "No <directories> entry uses realtime=\"yes\" or whodata=\"yes\": changes are only seen at the next scheduled scan.",
   "Add realtime=\"yes\" (or whodata=\"yes\") to /etc, /usr/bin, /usr/sbin, web roots.")
_R("WAZ-010", "wazuh", "medium", "Rootcheck disabled", ["T1014"], ["D3-SFA"], "rootcheck",
   "<rootcheck><disabled>yes</disabled>: hidden processes/ports and known rootkit artefacts are not checked.",
   "<rootcheck><disabled>no</disabled><frequency>43200</frequency></rootcheck>")
_R("WAZ-020", "wazuh", "high", "Active response without whitelist", ["T1499", "T1562.004"], ["D3-ITF"], "active-response",
   "Active response is enabled but <global> has no <white_list>: spoofed attacks can make Wazuh firewall-block "
   "your own gateways, DNS servers or the manager (self-inflicted DoS).",
   "Add <white_list>gateway, DNS, manager, jump hosts</white_list> to <global>.")
_R("WAZ-021", "wazuh", "low", "Active response block without timeout", ["T1499"], ["D3-ITF"], "active-response",
   "A blocking active-response (firewall-drop, host-deny, route-null) has no <timeout>: blocks are permanent.",
   "<timeout>600</timeout> (repeated_offenders for escalation).")
_R("WAZ-030", "wazuh", "high", "Remote syslog accepts UDP from anywhere",
   ["T1562.006", "T1565"], ["D3-ITF"], "log-collection",
   "<remote><connection>syslog</connection> over UDP with allowed-ips any/0.0.0.0/0 accepts spoofed log events from any host — attackers can forge or flood events.",
   "Restrict <allowed-ips> to log sources, prefer TCP/TLS relays, or use agents (connection secure).")
_R("WAZ-031", "wazuh", "medium", "Remote syslog without allowed-ips", ["T1565"], ["D3-ITF"], "log-collection",
   "A syslog <remote> block has no <allowed-ips>; behaviour falls back to permissive defaults on some versions.",
   "Declare <allowed-ips> explicitly.")
_R("WAZ-040", "wazuh", "high", "Agent enrollment without password", ["T1078", "T1562.001"], ["D3-CH"], "hids",
   "<auth><use_password>no</use_password>: anyone reaching 1515/tcp can enroll rogue agents and flood or poison data.",
   "<use_password>yes</use_password> with /var/ossec/etc/authd.pass, or ssl_agent_ca verification.")
_R("WAZ-041", "wazuh", "low", "Enrollment does not verify agent certificates", ["T1078"], ["D3-CH"], "hids",
   "<auth> lacks <ssl_agent_ca>; agent identity relies solely on the shared password (if any).",
   "Configure <ssl_agent_ca> and <ssl_verify_host>yes</ssl_verify_host>.")
_R("WAZ-050", "wazuh", "medium", "Email alerts over plaintext SMTP", ["T1040", "T1557"], ["D3-MENCR"], "alerting",
   "email_notification is on with a remote <smtp_server>; Wazuh's maild has no TLS, so alerts (hostnames, users, IOCs) travel in cleartext.",
   "Relay through a local MTA (smtp_server localhost) that enforces TLS upstream, or use integrations.")
_R("WAZ-060", "wazuh", "medium", "Vulnerability detection disabled", ["T1190", "T1068"], ["D3-SWI"], "vuln",
   "vulnerability-detector / vulnerability-detection is missing or disabled — exploitable packages go unreported.",
   "<vulnerability-detection><enabled>yes</enabled></vulnerability-detection> (4.8+) or enable the provider feeds.")
_R("WAZ-070", "wazuh", "medium", "log_alert_level too high", ["T1562.006"], ["D3-PM"], "alerting",
   "<alerts><log_alert_level> above 3 discards low-level events from alerts.log/json — early attacker activity (failed logins, new services) is never stored.",
   "<log_alert_level>3</log_alert_level> and filter in the dashboard instead.")
_R("WAZ-071", "wazuh", "low", "JSON alert output disabled", ["T1562.006"], ["D3-PM"], "alerting",
   "<jsonout_output>no</jsonout_output>: the indexer/filebeat pipeline receives no alerts.",
   "<jsonout_output>yes</jsonout_output>")
_R("WAZ-080", "wazuh", "high", "No log collection configured", ["T1562.006"], ["D3-PM"], "log-collection",
   "No <localfile> entries: auth, syslog, web and audit logs are never analysed.",
   "Add <localfile> blocks for journald/syslog, auth.log, audit.log and application logs.")
_R("WAZ-090", "wazuh", "low", "Security configuration assessment disabled", [], ["D3-ACH"], "hids",
   "<sca><enabled>no</enabled>: CIS-style drift is not reported.",
   "<sca><enabled>yes</enabled><scan_on_start>yes</scan_on_start></sca>")
_R("WAZ-091", "wazuh", "low", "Syscollector inventory disabled", [], ["D3-SWI"], "vuln",
   "Without syscollector there is no package/port/process inventory for vulnerability correlation and hunting.",
   "<wodle name=\"syscollector\"><disabled>no</disabled></wodle>")
_R("WAZ-100", "wazuh", "high", "Weak cluster key", ["T1078"], ["D3-CH"], "hids",
   "Cluster is enabled with an empty, short (<32 chars) or sample key: nodes can be impersonated.",
   "Generate a 32-char random key: openssl rand -hex 16.")
_R("WAZ-101", "wazuh", "medium", "Agent-to-manager connection over UDP", ["T1499"], ["D3-NTA"], "hids",
   "<remote><connection>secure</connection><protocol>udp</protocol> loses events under load without notice.",
   "<protocol>tcp</protocol>")

def finding(rid: str, file: str = "", line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None) -> Dict[str, Any]:
    """Build a finding from the rule catalog."""
    r = RULES.get(rid) or {"component": "misc", "severity": "info", "title": rid,
                           "attack": [], "d3fend": [], "telemetry": "", "detail": "", "fix": ""}
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {"rule": rid, "component": r["component"], "severity": sev,
        "title": r["title"], "detail": detail or r["detail"], "fix": r["fix"],
        "attack": list(r["attack"]), "d3fend": list(r["d3fend"]),
        "telemetry": r["telemetry"], "file": file, "line": int(line or 0), "evidence": evidence[:300],}
