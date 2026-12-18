# Phase A — Foundation SOC Stack

Wazuh SIEM ingesting real telemetry from real devices, with custom dashboards and a Suricata
IDS, in containers on a small box I own outright.

**Substrate:** HP EliteDesk mini (6-core i5, 16 GB, 256 GB NVMe) · Ubuntu Server 26.04 ·
Docker. **Stack:** [`deploy/soc-recon/`](../deploy/soc-recon/).

## Runbooks

| # | Step | Status |
|---|---|:--:|
| [00](runbooks/00-host-ubuntu-docker.md) | Ubuntu Server + Docker + UFW | ✅ |
| [01](runbooks/01-network-switch-cutover.md) | Wired cutover through the smart switch | ✅ |
| [02](runbooks/02-wazuh-4.14-upgrade.md) | Wazuh 4.9.2 → 4.14.6 clean rebuild | ✅ |
| [03](runbooks/03-windows-ssh-access.md) | SSH access to the Windows endpoint | ✅ |
| [04](runbooks/04-windows-agent-sysmon.md) | Wazuh agent + Sysmon on Windows | ✅ |
| [05](runbooks/05-wazuh-agent-update.md) | Native agent version management (Wazuh remote upgrade) | ✅ |
| [06](runbooks/06-suricata-ids-dashboards.md) | Suricata IDS on the host NIC + SOC Overview dashboard | ✅ |
| [07](runbooks/07-sca-ubuntu-26-04.md) | SCA coverage on Ubuntu 26.04 (adapted CIS policy) | ✅ |
| [08](runbooks/08-wazuh-log-retention.md) | Wazuh manager log retention (14-day host timer) | ✅ |
| [09](runbooks/09-tier2-backups.md) | Tier 2 backups: age-encrypted volume snapshots, verified and watched | ✅ |
| [10](runbooks/10-wazuh-inplace-upgrade.md) | Wazuh in-place upgrade 4.14.6 → 4.14.9 → 4.14.11, volumes kept | ✅ |
| [11](runbooks/11-time-sync-windows.md) | Time sync on the Windows endpoint: slewed every 17 minutes, no daily step | ✅ |
| [12](runbooks/12-hyperv-host.md) | Hyper-V on the Windows endpoint, with every earlier check read again | ✅ |
| [13](runbooks/13-host-watchdog.md) | Host watchdog: a frozen box reboots itself | ✅ |

## Acceptance

- [x] Stack green; dashboard reachable *(4.14.6)*
- [x] ISM retention policy active and version-controlled
- [x] All 3 endpoint agents active — Windows, Linux, macOS
- [x] Suricata events visible in the dashboard *(Suricata 8.0.6 on `eno1`, ET Open 52,245 rules;
      proven with a live `GPL ATTACK_RESPONSE id check returned root` hit, not just "sensor up";
      it runs 8.0.7 with 53,158 rules as of 2026-10-15)*
- [x] ≥1 custom dashboard with ≥3 visualizations exported —
      [`dashboards/talonsoclab-soc-overview.ndjson`](../dashboards/talonsoclab-soc-overview.ndjson)
      (5 panels: alerts over time by endpoint, severity, MITRE ATT&CK tactics, top rules,
      Suricata signatures)
- [x] [Post portfolio site blog post](https://talons.blog/blog/phase-a-active-is-not-proof/)

## Not in Phase A

Sigma rule pack (B), Active Directory (C), honeynet (D), pfSense/VLANs (dropped in the docker
pivot), HA and SOAR (out of scope).

## Feeding CASA

The digest collector is written to emit a deterministic `{date}-intake.json` on CASA's
`soc-intake/v1` contract. It is not deployed yet, so no intake has come from live telemetry. That
artifact is the seam for **[CASA](https://github.com/ktalons/casa-ai-agent)**, my separate
multi-agent reasoning layer. TalonSocLab is the data plane; CASA does the analysis.

## History

Phase A originally ran as Proxmox VMs on a shared university host. That host died in May 2026,
so I bought a small SFF and pivoted to docker-compose.
