# Phase C: Active Directory attack and defense

A small Windows domain, weak on purpose, built by hand on the lab's Hyper-V host. In progress.

The plan is a domain controller with a certificate authority, a member server, a workstation
and a Kali attacker on one internal virtual switch. The switch is fenced, and the fence is
tested from every side before anything weak joins. The range now holds all four:
the attacker, a domain controller with its certificate authority, a member server and a
workstation, both joined. Each Windows VM runs Sysmon and a Wazuh agent.

## Runbooks

Each runbook is run by hand first, one section at a time, and records what it showed.

| # | Step | Status |
|---|---|:--:|
| [00](runbooks/00-range-media.md) | Range media: the install images, fetched, hashed and pinned | ✅ |
| [01](runbooks/01-switch-and-fence.md) | The range switch and its fence, tested from the range and from the home LAN | ✅ |
| [02](runbooks/02-attacker-vm.md) | The attacker VM: Kali from the prebuilt Hyper-V image | ✅ |
| [03](runbooks/03-domain-controller.md) | The domain controller: fenced before first start, installed, patched once, promoted, way out closed | ✅ |
| [04](runbooks/04-certificate-authority.md) | The certificate authority: an enterprise CA on the DC, its defaults read back, LDAP over TLS on | ✅ |
| [05](runbooks/05-member-server.md) | The member server: Server Core, fenced, patched once, way out closed, joined to the domain | ✅ |
| [06](runbooks/06-workstation.md) | The workstation: Windows 11 LTSC with a virtual TPM, fenced, patched once, joined, an ordinary user signed in | ✅ |
| [07](runbooks/07-member-server-sensors.md) | Sysmon and the Wazuh agent on the member server and the workstation, proven from the manager | ✅ |
| [08](runbooks/08-domain-controller-sensors.md) | Sysmon and the Wazuh agent on the domain controller, and what a DC's logs add | ✅ |

All four VMs share a checkpoint set, taken once the sensors were in and restored once to prove
it works, so the range can return to a known state after each attack. A service account with an
SPN and the weaknesses planted on purpose come next.

## Investigation scenarios

The classic AD chain comes first and provides the live detection baseline. The second
scenario follows Active Directory Certificate Services (AD CS) and adds a blind replay
with bursts, overlapping activity, a quick retry and a decoy interaction. The
[chain two evidence plan](chain-two-evidence-plan.md) defines the proposed timing,
evidence sources and scoring. Finalize the live AD CS criteria after the classic chain
closes and the CA's audit events have been verified on the range.

## Image pin

[`images.json`](images.json) holds the name, size and SHA-256 of each install image. The
installed build of each VM is added when that VM reports one.

[Back to the documentation index](../docs/README.md)
