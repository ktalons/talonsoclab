# Hyper-V on the Windows endpoint: a hypervisor that is still a monitored host

> **What this does:** turns the Windows endpoint into a Hyper-V host for the Phase C range
> without losing what Phases A and B proved on it. It stays agent 001, keeps Sysmon, and keeps
> its key-only SSH as the management plane.
>
> **Why it matters for a SOC:** the range needs somewhere to run, and a second machine was not
> bought for it. Changing a monitored host this much can quietly break the monitoring, so
> every claim the lab made about this endpoint is checked again afterwards and not assumed.
>
> Steps are tagged **[MAC]**, **[WIN]** (the endpoint) and **[BOX]** (the SOC host). Real
> names and addresses are placeholders.
>
> **Enabled 2026-11-30.** Acceptance read 2026-12-04.

---

## 0. Read the host before changing it — [WIN]

Memory, disk and virtualization, measured and not assumed:

```powershell
Get-CimInstance Win32_ComputerSystem | Format-List TotalPhysicalMemory, HypervisorPresent
Get-CimInstance Win32_OperatingSystem | Format-List FreePhysicalMemory, BuildNumber
Get-Volume | Where-Object DriveLetter
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
Get-Process | Sort-Object WS -Descending | Select-Object -First 8 Name, WS
```

What it showed here, and why each mattered:

- **The host's own memory use was higher than estimated.** About 5.9 GB at idle against a
  guess of 4. The vendor's support agents held about 2 GB of it across ten processes.
- **A hypervisor was already present** with the Hyper-V feature Disabled, and
  virtualization-based security read as running. So Phase B's results already ran above one.
- **`VirtualizationFirmwareEnabled` read False on the same read** that showed a hypervisor
  present. On a host already above a hypervisor, that field did not describe the BIOS.

## 1. Remove what the range will not have room for — [WIN]

The vendor's support agent, its recovery plugin, its services and its daily update task came
off by hand through Settings before the reboot. Free memory at idle went from 9.9 GB to
12.5 GB. The management engine components stay.

Check afterwards that no service, process or scheduled task of the vendor's is left.

## 2. Enable the feature — [WIN]

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
```

`-NoRestart` on purpose: the reboot is its own step, taken when the time sync fix
([runbook 11](11-time-sync-windows.md)) and the removal above can share it. One reboot, three changes proven together.

## 3. Reboot and verify — [WIN], [BOX]

Within a few minutes of boot:

```powershell
Get-VMHost
(Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State
Get-VM
Get-VMSwitch
Get-Service WazuhSvc, Sysmon64
```

Want: `Get-VMHost` answers, the feature is `Enabled`, no VM yet, both services Running.

**Hyper-V creates its own `Default Switch`,** internal, with NAT and DHCP. The range never
uses it. The range gets a switch of its own, and what the Default Switch can reach is checked
when the fence is built.

On the manager, agent 001 is Active and its Sysmon events are indexed within 10 minutes of
boot. Here the first one landed 28 seconds after boot.

Then the harness's own prerequisites, read-only:

```bash
bun tools/art-harness.ts check-prereqs --all --host <WIN-ALIAS>
```

Want every prerequisite met.

## 4. Prove nothing Phase B validated was lost — [MAC], [WIN]

Every rule that validated in Phase B is run again on the changed host. Run the sessions from
a scratch worktree, so Phase B's published evidence and layers stay byte for byte:

```bash
git worktree add --detach <path outside the repo>
```

The tools resolve their root from their own folder, so records and evidence land in the
worktree. Copy the session records out afterwards.

Here all 14 validated again, across two sessions. Twelve did in the first. The other two
needed a fresh boot, for the reason in [runbook 11](11-time-sync-windows.md), section 4.

## 5. A quiet day — [BOX]

With Hyper-V on and no VM running, count one quiet 24 hours lab-wide: no package install on
the SOC host, no harness session, no maintenance.

Two things inflated the first reads, and neither was Hyper-V:

- **A cloud sync client on the endpoint** raised about 1,000 alerts a day on one stock
  process-access rule. Turning off its autostart stopped the main process. Its background
  sync service still starts by itself some hours after boot and raises about 480 a day.
- **Unattended upgrades on the SOC host** are real package installs under audit, several
  thousand alerts on a day they run. They are not suppressed. The quiet day is read on a day
  without one.

A window that begins at a boot is not quiet either. The first half hour after boot held more
than 2,000 alerts.

## 6. Memory baseline for the range — [WIN]

Read free memory at idle a day after boot. That number, less the VMs' planned memory, says
whether the range fits before anything is built. Here: 23.8 GB installed after a RAM swap,
19.7 GB free at idle.

## Undo

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
```

and a reboot. A hypervisor was present before the feature was enabled (section 0), so expect
one after the undo too. The undo itself has not been run.

## Acceptance

- [x] `Get-VMHost` answers, agent 001 Active, Sysmon events indexed within 10 minutes of boot
- [x] Harness prerequisites all met on the Hyper-V host (15 of 15)
- [x] Every rule that validated in Phase B validates again on the Hyper-V host (14 of 14)
- [x] A quiet 24 hours reads 3,000 alerts or fewer lab-wide (2,761)
