# Documentation

Every page in TalonSocLab, by phase, and what it covers.

## Phase A: foundation SOC stack

| Page | What it covers |
|---|---|
| [Phase A overview](../phase-a-foundation/README.md) | The runbook order, acceptance, what Phase A left out, and the CASA feed |
| [00 Host: Ubuntu Server and Docker](../phase-a-foundation/runbooks/00-host-ubuntu-docker.md) | Moving the SOC host from Windows to Ubuntu Server with Docker |
| [01 Network cutover](../phase-a-foundation/runbooks/01-network-switch-cutover.md) | WiFi to wired through the smart switch |
| [02 Wazuh 4.14 upgrade](../phase-a-foundation/runbooks/02-wazuh-4.14-upgrade.md) | Wazuh 4.9.2 to 4.14.6 as a clean rebuild |
| [03 Windows SSH access](../phase-a-foundation/runbooks/03-windows-ssh-access.md) | SSH into the Windows endpoint |
| [04 Windows agent and Sysmon](../phase-a-foundation/runbooks/04-windows-agent-sysmon.md) | The Wazuh agent and Sysmon on the Windows endpoint |
| [05 Wazuh agent updates](../phase-a-foundation/runbooks/05-wazuh-agent-update.md) | Agent version management on the Ubuntu host |
| [06 Suricata and dashboards](../phase-a-foundation/runbooks/06-suricata-ids-dashboards.md) | Suricata IDS on the host NIC and the SOC Overview dashboard |
| [07 SCA on Ubuntu 26.04](../phase-a-foundation/runbooks/07-sca-ubuntu-26-04.md) | Adapting the shipped CIS policy |
| [08 Log retention](../phase-a-foundation/runbooks/08-wazuh-log-retention.md) | 14 days of dated manager logs on disk |
| [09 Tier 2 backups](../phase-a-foundation/runbooks/09-tier2-backups.md) | Encrypted volume snapshots on an external drive |
| [10 Wazuh in-place upgrade](../phase-a-foundation/runbooks/10-wazuh-inplace-upgrade.md) | 4.14.6 to 4.14.9, then 4.14.11, with volumes kept |
| [11 Time sync on the Windows endpoint](../phase-a-foundation/runbooks/11-time-sync-windows.md) | No daily clock step, and the Sysmon clock limit it does not fix |
| [12 Hyper-V host](../phase-a-foundation/runbooks/12-hyperv-host.md) | The endpoint as a hypervisor that is still monitored |
| [13 Host watchdog](../phase-a-foundation/runbooks/13-host-watchdog.md) | A frozen box reboots itself in minutes |

## Phase B: detection engineering

| Page | What it covers |
|---|---|
| [Phase B writeup](../phase-b-detection/README.md) | One rule end to end, the validation results, and the misses with their causes |
| [Noise baseline](../phase-b-detection/NOISE-BASELINE.md) | The alert volume measured before any rule was written |
| [Sigma constructs](../phase-b-detection/CONSTRUCTS.md) | Every Sigma construct the 18 ports met and how each is written in Wazuh XML |

## Phase C: Active Directory attack and defense

| Page | What it covers |
|---|---|
| [Phase C overview](../phase-c-active-directory/README.md) | The range, its runbooks so far, and the image pin |
| [00 Range media](../phase-c-active-directory/runbooks/00-range-media.md) | The install images, fetched, hashed and pinned |
| [01 Range switch and fence](../phase-c-active-directory/runbooks/01-switch-and-fence.md) | An internal switch with NAT, fenced per VM and tested from every side |
| [02 Attacker VM](../phase-c-active-directory/runbooks/02-attacker-vm.md) | Kali from the prebuilt Hyper-V image, by wizard and by cmdlet |
| [03 Domain controller](../phase-c-active-directory/runbooks/03-domain-controller.md) | From an empty VM to a promoted DC, fenced first and closed before any weakness |
| [04 Certificate authority](../phase-c-active-directory/runbooks/04-certificate-authority.md) | An enterprise CA on the DC, what Windows chose with nothing named, and LDAP over TLS |
| [05 Member server](../phase-c-active-directory/runbooks/05-member-server.md) | Server Core from the same pin, fenced, closed and joined, with the CA checked from the member |
| [06 Workstation](../phase-c-active-directory/runbooks/06-workstation.md) | Windows 11 LTSC with a virtual TPM, closed, joined, and an ordinary user's first sign-in |
| [07 Member server and workstation sensors](../phase-c-active-directory/runbooks/07-member-server-sensors.md) | Sysmon and a passworded Wazuh enrollment, refused first, then proven from the manager |
| [08 Domain controller sensors](../phase-c-active-directory/runbooks/08-domain-controller-sensors.md) | The same on the DC, plus its audit policy, what the manager drops, and its volume |
| [Chain two investigation plan](../phase-c-active-directory/chain-two-evidence-plan.md) | AD CS, machine-speed replay and the evidence needed to reconstruct it |

## Phase D: Honeynet and threat intelligence

| Page | What it covers |
|---|---|
| [Phase D honeynet plan](../phase-d-honeynet/README.md) | T-Pot, passive ArtexPot-inspired decoys and the evidence flow into Wazuh and OpenCTI |

## Deployment and tools

| Page | What it covers |
|---|---|
| [soc-recon](../deploy/soc-recon/README.md) | The compose stack: two workloads on one box |
| [AppArmor profiles](../deploy/soc-recon/apparmor/README.md) | One profile per service |
| [Credential rotation](../deploy/soc-recon/wazuh/SECURITY.md) | Rotating the stack off Wazuh's published default credentials, and verifying it |
| [ISM retention policies](../deploy/soc-recon/wazuh/ism/README.md) | Index State Management policies for the Wazuh indexer, kept in git |
| [Shared agent-group configs](../deploy/soc-recon/wazuh/shared/README.md) | Config the manager pushes to agents by group |
| [Security policy](../SECURITY.md) | How to report a vulnerability privately |
| [Tools](../tools/README.md) | The lab's TypeScript tools, including the coverage gate and the Atomic Red Team harness |

[Back to the README](../README.md)
