# OIdsCfg — Offline IDS / IPS Configuration & Ruleset Auditor
# Audits intrusion-detection configuration and rulesets off disk and
# read-only across Suricata (suricata.yaml), Snort 2 (snort.conf) and
# Snort 3 (snort.lua), Zeek (local.zeek, node.cfg, networks.cfg,
# zeekctl.cfg) and Wazuh / OSSEC (ossec.conf). A minimal YAML parser
# and a signature (rule file) analyser back per-engine checks of HOME_NET
# / address variables, enabled rules and thresholds, logging / EVE,
# detection coverage and dangerous or disabled settings — producing a
# coverage matrix, a score, an A–F grade and TXT / MD / JSON / CSV /
# SARIF export. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
