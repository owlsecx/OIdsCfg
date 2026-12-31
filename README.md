<h1 align="center">🦉 OIdsCfg</h1>

<p align="center"><b>Offline IDS / IPS Configuration &amp; Ruleset Auditor</b><br/>
Suricata · Snort 2/3 · Zeek · Wazuh / OSSEC · HOME_NET · rules · logging · coverage matrix</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OIdsCfg/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY.** Audit only sensors you own or are
> explicitly permitted to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OIdsCfg audits intrusion-detection / prevention configuration and rulesets from
disk, strictly read-only, across Suricata (`suricata.yaml`), Snort 2
(`snort.conf`) and Snort 3 (`snort.lua`), Zeek (`local.zeek`, `node.cfg`,
`networks.cfg`, `zeekctl.cfg`) and Wazuh / OSSEC (`ossec.conf`). A minimal YAML
parser and a signature (rule-file) analyser back per-engine checks of
`HOME_NET` / address variables, enabled rules and thresholds, logging / EVE
output, detection coverage and dangerous or disabled settings. It produces a
coverage matrix across MITRE ATT&CK-style categories, scores an A–F grade, and
exports HTML / TXT / Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

An IDS is only as good as its config: `HOME_NET: any` blinds every direction
rule, EVE/logging disabled means no evidence, a ruleset where half the sigs are
commented out gives false comfort. Each engine has its own syntax, so I wanted
one offline tool that reads them all, analyses the actual rule files, and shows
a coverage matrix and a graded report — so I can see exactly where the sensor is
deaf.

## ✨ Features

- **Suricata** — `suricata.yaml` vars, rule-files, EVE/logging, af-packet
- **Snort 2 / 3** — `snort.conf` / `snort.lua`, `ipvar`, includes, preprocessors
- **Zeek** — `local.zeek`, `node.cfg`, `networks.cfg`, `zeekctl.cfg`
- **Wazuh / OSSEC** — `ossec.conf` rules, decoders, active response
- **Signature analyser** — Suricata / Snort rule syntax, enabled vs commented,
  thresholds, flow direction
- **HOME_NET / address variables** sanity (`any`-everywhere detection)
- **Coverage matrix** across detection categories
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery, standalone `--rules` file analysis
- **Exports** — HTML / TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Self-test** (`--demo`), interactive TUI and a full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any IDS setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OIdsCfg.git
cd OIdsCfg
pip install .          # installs the `OIdsCfg` command
# or: python3 -m oidscfg
```

## 🚀 Usage

```bash
OIdsCfg                                          # interactive menu
OIdsCfg --demo                                   # sample sensor configs
OIdsCfg --suricata /etc/suricata/suricata.yaml   # audit Suricata
OIdsCfg --snort /etc/snort/snort.conf            # audit Snort
OIdsCfg --zeek /opt/zeek/etc                     # audit Zeek
OIdsCfg --rules local.rules --coverage           # ruleset + coverage matrix
OIdsCfg --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
OIdsCfg --explain SUR-000 | --list-rules | --version
OIdsCfg --root ./image -o report.html            # the file name decides the format
OIdsCfg --root ./image --accept accepted.json    # known exceptions, see below
OIdsCfg --root ./image --baseline old.json       # new and resolved findings
OIdsCfg --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a IDS configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "SUR-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`oidscfg/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalog`,
`file_helpers`, `yaml_parser`, `address_helpers`, `signature_analyser`, the
engine analysers (`suricata`, `snort`, `zeek`, `wazuh`), `discovery`,
`coverage_matrix`, `scoring`, `rendering`, `exports`, `save_clipboard`,
`demo_selftest`, `rule_catalog_views`, `interactive_modules`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OIdsCfg/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
