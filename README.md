![TalonSocLab: personal SOC home lab](assets/talon-waveform.png)

[![Phase](https://img.shields.io/badge/phase-C%20%C2%B7%20in%20dev-89b4fa)](https://ktalons.github.io/projects/talonsoclab/)
[![Last commit](https://img.shields.io/github/last-commit/ktalons/talonsoclab)](https://github.com/ktalons/talonsoclab/commits/main)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14-blue)](https://wazuh.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)](https://attack.mitre.org/)
[![Report a vulnerability](https://img.shields.io/badge/security-report_a_vulnerability-d73a49?logo=github)](https://github.com/ktalons/talonsoclab/security/advisories/new)

## Status

| Phase<img src="assets/spacer.png" width="260" height="1" alt=""> | Deliverable<img src="assets/spacer.png" width="700" height="1" alt=""> | |
|---|---|:---:|
| **A — Foundation SOC Stack** | Wazuh + Sysmon + Suricata, real-device agents, custom dashboards | <img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> |
| **A+ — Hardening** | Host timers with failure alerts, log retention, secrets out of argv, credential rotation, encrypted Tier 2 backups | <img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> |
| **B — Detection Engineering** | Sigma rule pack validated against MITRE ATT&CK | <img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> |
| **C — AD Attack & Defense** | Mini-AD, top-5 detection chain, purple-team report | ⏭ |
| **D — Honeynet + Threat Intel** | T-Pot and passive decoys into OpenCTI with threat-intel enrichment | 🔴 |

<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> complete &nbsp;·&nbsp; 🚧 in progress &nbsp;·&nbsp; ⏭ next &nbsp;·&nbsp; 🔴 not started

<details>
<summary>Milestones: what each closed phase delivered</summary>

**Phase A: foundation and hardening** (closed 2026-10-25)

- Host timers with failure alerts
- 14-day log retention
- No secret in any process's arguments
- Credentials rotated
- Age-encrypted backups the SIEM itself watches

**Phase B: detection engineering** (closed 2026-11-30)

- The noise baseline measured first
- A pack of Sigma rules ported to Wazuh by hand, each mapped to MITRE ATT&CK and pinned by test cases
- The pack run against Atomic Red Team tests on a real Windows endpoint
- A rule counts as validated only if it raised a live alert inside its test's window
- The results, the misses and how to recompute every number: [Phase B writeup](phase-b-detection/README.md)

</details>

## Why

This is my first home lab. I learn by building the thing instead of reading about it, so I'm standing up a small SOC end to end and keeping it public for anyone coming up behind me.

## Documentation

- [Phase A overview](phase-a-foundation/README.md): the stack, its eleven runbooks, and acceptance
- [Phase B writeup](phase-b-detection/README.md): the rule pack, its validation, and every miss with its cause
- [Phase C overview](phase-c-active-directory/README.md): the range build and both investigation scenarios
- [Documentation index](docs/README.md): every page in the repo, by phase

<details>
<summary>Design, reference, and project records</summary>

- [Tools](tools/README.md): leakcheck, the rule pipeline, the Atomic Red Team harness, and the coverage gate
- [Phase D honeynet plan](phase-d-honeynet/README.md): T-Pot, passive decoys and the evidence flow into Wazuh and OpenCTI

</details>

## Contributing and security

Issues and corrections are welcome. Report anything security-related privately through the
[advisory form](https://github.com/ktalons/talonsoclab/security/advisories/new), never in a
public issue; [SECURITY.md](SECURITY.md) has the details.

## Follow along

<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> Project page: <https://ktalons.github.io/projects/talonsoclab/><br>
<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> Blog posts as each phase ships: <https://ktalons.github.io/blog/><br>
<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> CASA (reasoning layer): <https://github.com/ktalons/casa-ai-agent><br>
<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> Main site: <https://ktalons.github.io/><br>
<img src="assets/talon-glyph-64.png" width="20" align="top" alt=""> LinkedIn: <https://www.linkedin.com/in/ta1ons/>
