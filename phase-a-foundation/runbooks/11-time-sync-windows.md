# Time sync on the Windows endpoint: no more daily clock step

> **What this does:** makes the Windows endpoint correct its clock every 17 minutes in small
> slews, in place of one large step a day.
>
> **Why it matters for a SOC:** detection rules join events by time. A clock that jumps two
> seconds once a day puts some events on the wrong side of others, and a Kerberos realm built
> on that host inherits the problem. This runbook also records what the fix does not reach:
> Sysmon's network and DNS events keep their own clock, and that limit is now guarded in the
> test harness.
>
> Steps are tagged **[MAC]** and **[WIN]** (the endpoint, over SSH from [runbook 03](03-windows-ssh-access.md)). Real
> names and addresses are placeholders such as `<WIN-HOST>`.
>
> **Applied 2026-11-30.** Acceptance read 2026-12-03.

---

## 0. The symptom, and the cause from the endpoint's own logs — [WIN]

The clock was stepped forward by 1.4 to 2.4 seconds on most days. Find the cause before
changing anything. Three reads show it.

```powershell
w32tm /query /status
w32tm /query /configuration
sc.exe qc w32time
```

Then the steps themselves. Kernel-General event 1 records every time change with the old and
new time:

```powershell
$f = @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-General'; Id=1}
$f.StartTime = (Get-Date).AddDays(-14)
Get-WinEvent -FilterHashtable $f | Format-List TimeCreated, Message
```

And the time service's own events (35 and 37) in the same log, provider
`Microsoft-Windows-Time-Service`.

What they showed here:

1. **One correction a day.** The service was `Manual` with trigger start. Its NTP client came
   up at about the same time each day and synchronized 16,384 seconds later, which is the
   configured `SpecialPollInterval`. Between those times the status read
   `Leap Indicator: 3 (not synchronized)` and `Source: Local CMOS Clock`.
2. **A day of drift is over a second.** About 1 to 2.4 seconds, ordinary for a desktop crystal.
3. **Over one second is stepped, not slewed.** `MaxAllowedPhaseOffset` is 1. All eight changes
   of half a second or more in 14 days were between 1.437 and 2.368 seconds, each made by the
   service's own `svchost.exe`.

Not established: what starts the service at that hour each day. It does not change the fix.

## 1. Save the current state — [WIN]

Everything the fix touches, so the undo is a restore and not a guess:

```powershell
sc.exe qc w32time
sc.exe qtriggerinfo w32time
reg.exe query HKLM\SYSTEM\CurrentControlSet\Services\W32Time /s
w32tm /query /configuration
```

Keep the output off the endpoint.

## 2. Apply — [WIN]

Many small corrections that are slewed, in place of one large one that is stepped.

```powershell
sc.exe config w32time start= delayed-auto
$k = 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient'
reg.exe add $k /v SpecialPollInterval /t REG_DWORD /d 1024 /f
w32tm /config /update
Restart-Service w32time -Force
w32tm /resync /rediscover
```

- The service now runs all day. `delayed-auto` starts it about two minutes after boot.
- The poll is 1,024 seconds. At the measured drift that is 20 to 30 milliseconds a poll.
- `MaxAllowedPhaseOffset` stays at 1. After the fix a step should never happen, so a step in
  the System log becomes an alarm.

**The first `/resync` can lose a race with the restart** and answer "no time data was
available". The status then reads "not synchronized" for a few minutes. Read it again after
the reboot before judging.

Reboot once. Here the reboot was shared with enabling Hyper-V ([runbook 12](12-hyperv-host.md)).

## 3. Verify — [WIN]

About five minutes after boot:

```powershell
w32tm /query /status
w32tm /query /peers
```

Want `Leap Indicator: 0`, a named source and a recent `Last Successful Sync Time`.

**`Poll Interval` in the status can read 14 or 15 (16,384 or 32,768 s) and still be fine.**
That field is the service's own ceiling. `/query /peers` shows the time to the next poll, and
that follows `SpecialPollInterval`.

Then wait 72 hours and repeat the Kernel-General query from section 0 with the boot time as
`StartTime`. Want no change of one second or more.

## 4. What this does not fix: Sysmon's network and DNS event times

A day and a half after boot, with no step in the log, Sysmon's DNS event (22) for a test
process was stamped 1.9 seconds **before** that process's own create event (1). The cause is
in how Sysmon listens:

```powershell
logman query "SYSMON TRACE" -ets
logman query "SysmonDnsEtwSession" -ets
```

Both sessions report `Clock Type: Performance`. The channel that carries process creation
reports `Clock Type: System`. A session on the performance clock takes its time reference
when it starts and does not follow the time service afterwards, so events 3 and 22 fall
behind at the rate the crystal drifts. Here that is about 0.65 seconds a day.

What follows from it:

- Past about one second, Sysmon can no longer name the process on a short-lived lookup. The
  event carries `<unknown process>`, and a rule that matches the image on event 3 or 22
  stays quiet. That is a detection gap on any long-running host, not only a lab nuisance.
- Sysmon 15.21 refuses a service stop, so only a reboot resets the gap.
- The test harness now measures the gap before any test that needs it and refuses to run
  past one second (`tools/art-harness.ts`, the `clock` step). A miss the clock made can no
  longer be recorded as a miss.

Not tested: whether reapplying the Sysmon config restarts the two sessions.

## Undo

Restore the saved registry key, set the service back to `Manual` (`sc.exe config w32time
start= demand`), restart the service.

## Acceptance

- [x] Cause identified from the endpoint's logs and written down before the fix
- [x] The service names a source and its last sync succeeded
- [x] No clock step over one second across 72 hours (73.5 hours read, none over half a second)
- [x] The harness refuses an event 3 or event 22 test while the Sysmon gap is over one second
- [x] Both rules lost to the gap validate in a session the harness admitted (gap 0.000 s)
