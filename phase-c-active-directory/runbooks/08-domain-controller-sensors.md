# The domain controller's sensors: Sysmon and the Wazuh agent on DC01

> **What this does:** swaps the DC's staged Sysmon 15.22 for the range's 15.30, installs it
> with the pinned sysmon-modular config, installs the Wazuh 4.14.11 agent, enrolls it against
> the passworded `authd`, and proves the result from the **manager**. Then it reads, without
> changing, what a domain controller adds: its audit policy, which of its Security events the
> manager keeps, how loud it is, and where its clock comes from.
>
> **Why it matters for a SOC:** the DC issues every Kerberos ticket and holds the CA's key.
> Most of an AD attack chain ends here or passes through here, so a DC with no sensor is the
> biggest blind spot the range can have. It is also where a green agent proves the least. The
> Security log is busy, and most of what a defender wants from it is dropped on the manager
> before it is indexed. Section 9 measures that.
>
> It follows the [member server's sensors](07-member-server-sensors.md) and differs where a
> domain controller differs from a member server. The table below lists each difference.
>
> Steps are tagged **[MAC]**, **[BOX]** (the SOC host), **[WIN]** (the Hyper-V host) and
> **[DC]**. Every **[DC]** step runs from a PowerShell window on the host, through PowerShell
> Direct with `Invoke-Command`, so there is never a second prompt to confuse with the first.
> Real names and addresses are placeholders: `<soc-ip>`, `<domain>` and `<netbios-name>`.
> `soc-host` and `win-endpoint` are SSH host names on the Mac.
>
> **Prerequisites:** [runbook 07](07-member-server-sensors.md) section 1b run, so 4.14.11 and
> Sysmon 15.30 are on `SRV01`, and `SRV01` running for section 3.
>
> **Run 2026-12-20, by hand, one section at a time.** Section 11 records what each step showed.

---

## What differs from SRV01, and the choice made

| | SRV01 | DC01 | Choice here, and why |
|---|---|---|---|
| Sysmon staged | 15.30 | 15.22 | Swap to 15.30 (section 3). Copied from SRV01 through the host, because the DC's way out is closed for good. |
| Sysmon config | pinned sysmon-modular | same file, same hash | **No DC-specific config.** One hash across the range keeps the hash gate meaningful. Section 9c measures volume, so tuning starts from numbers. |
| Desktop | Server Core | Desktop Experience | Still PowerShell Direct, so every paste path is the one SRV01 used. The DC's console is the fallback. |
| Agent group | `phase-c-windows` | **same as SRV01** | One range, one Windows group. |
| Security log | quiet member | the KDC, the CA, the directory | Collected by the agent's stock config, which drops none of the DC events that matter. The **manager** keeps only level 3 and up, so most DC success events stop there. Measured in 9b, not fixed here. |
| Audit policy | not read | read back | **Read, change nothing.** CA auditing is a later decision; the commands are at the end. |
| Test events | `whoami /all` → 100411 | the same, plus a Kerberos service ticket → 4769 → stock 60106 | The second one proves the Security path, the part a DC adds. |
| Time source | VM IC provider | read back in 9d | Recorded, not changed. |

## 0. The order, and why it is this order

| Step | Why here |
|---|---|
| 1. Preflight, manager side | every check fails before the one it would otherwise mask |
| 2. Preflight, DC side | ports, DC healthy, nothing installed yet |
| 3. Swap Sysmon to 15.30 | before anything is installed, so only one version is ever installed |
| 4. Sysmon | **before the agent**, so the agent's install command line is recorded by a live sensor |
| 5. Agent, without the password | negative control: authd must refuse it |
| 6. Password in as a file | never on a command line, never displayed |
| 7. Verify from the manager | the DC reporting itself healthy is what must not be trusted |
| 8. Test events | one Sysmon alert and one Security alert, each with a known rule ID |
| 9. What a DC adds, read only | audit policy, what the manager keeps, volume, clock |
| 10. Clean up | the password is used once; 15.22 goes too |

The order of 4 and 5 matters. On this run the agent went in before Sysmon, by a slip (section
11). The install command carried no password, but the DC's Sysmon log has no record of it, so
the password check in section 10 covers less here than it does on SRV01.

## 1. Preflight, manager side — [BOX]

```bash
cd ~/talonsoclab/deploy/soc-recon
M="docker compose exec -T wazuh.manager"
$M /var/ossec/bin/wazuh-control info < /dev/null
$M cat /var/ossec/etc/authd.pass < /dev/null | cmp - wazuh/authd.pass && echo SAME
tr -d "[:graph:]" < wazuh/authd.pass | od -c
$M ls -la /var/ossec/etc/shared/phase-c-windows/ < /dev/null
$M /var/ossec/bin/agent_groups -l < /dev/null
$M /var/ossec/bin/agent_control -l < /dev/null
```

Want: `4.14.11`; `SAME`, so authd loaded the file on disk; a single `\n` and nothing else in
the `od` line, so no stray byte rides along with the password; `agent.conf` and `merged.mg`
as `wazuh:wazuh`; the group listed; and **no** agent named `DC01`. `cmp` and `tr` print no
password character. Write down the group's count and the agent list: section 7 compares
against them.

## 2. Preflight, DC side — [WIN], [DC]

In an administrator PowerShell on the host, once:

```powershell
$c = Get-Credential <netbios-name>\Administrator
```

Then:

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  foreach ($p in 1514, 1515) {
    $t = Test-NetConnection <soc-ip> -Port $p
    "${p}: $($t.TcpTestSucceeded)"
  }
  Get-Service NTDS,DNS,Kdc,Netlogon,CertSvc,
    Sysmon64,WazuhSvc -ea 0 | ft Name, Status
  cd C:\lab\install
  (Get-FileHash sysmonconfig.xml).Hash
  (Get-ChildItem).Name
}
```

Want: both ports `True`; only the five DC services listed, all `Running`; the config at
`4516404FA30EE87CEA558567820CDC78863CC4AB07889519E49EAC3CCA92E0D2`; and the 4.14.11 MSI in
the file list, put there by the member server runbook's section 1b.

**The DC services are read first** so that a fault after section 4 or 5 is not blamed on the
sensors, or the other way round.

## 3. Swap Sysmon to 15.30 — [WIN], [DC]

The DC can't fetch, so 15.30 comes from SRV01 in two PowerShell Direct hops, through a file on
the host. Not into the host's own `C:\lab\install`: the host is a monitored endpoint too and
keeps its own Sysmon there. Inside the DC, `Stop` halts the renames at the first error, so a
failed rename never leaves the DC with no Sysmon folder. On the host, a failed pasted line does
not stop the lines after it, so read each line's output before the next block.

```powershell
$ErrorActionPreference = 'Stop'
$i = 'C:\lab\install'
$z = 'C:\lab\Sysmon.zip'
$s = New-PSSession -VMName srv01 -Credential $c
Copy-Item "$i\Sysmon.zip" $z -FromSession $s
Remove-PSSession $s
(Get-FileHash $z).Hash
$s = New-PSSession -VMName dc01 -Credential $c
Invoke-Command $s {
  $ErrorActionPreference = 'Stop'
  cd C:\lab\install
  Rename-Item Sysmon.zip Sysmon-15.22.zip
  Rename-Item Sysmon Sysmon-15.22
}
Copy-Item $z "$i\Sysmon.zip" -ToSession $s
Invoke-Command $s {
  cd C:\lab\install
  (Get-FileHash Sysmon.zip).Hash
  Expand-Archive Sysmon.zip Sysmon
  $x = Get-Item Sysmon\Sysmon64.exe
  $x.VersionInfo.FileVersion
  "$((Get-AuthenticodeSignature $x).Status)"
  (Get-ChildItem).Name
}
Remove-PSSession $s
Remove-Item $z
$ErrorActionPreference = 'Continue'
```

Then read SRV01's copy, the third hash:

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  (Get-FileHash C:\lab\install\Sysmon.zip).Hash
}
```

Want three equal hashes (host, DC, SRV01), `15.30` and `Valid`. The zip carries no signature
of its own, so its hash, equal on three machines, is the gate; the signature then covers the
binary inside it.

## 4. Sysmon — [DC]

The block refuses two things before it installs anything: a config whose hash is not the pin,
and a Sysmon that is not 15.30.

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  cd C:\lab\install
  $w = '4516404FA30EE87CEA558567820CDC78' +
       '863CC4AB07889519E49EAC3CCA92E0D2'
  $g = (Get-FileHash sysmonconfig.xml).Hash
  if ($g -ne $w) { throw 'CONFIG HASH MISMATCH' }
  $x = Get-Item Sysmon\Sysmon64.exe
  $v = $x.VersionInfo.FileVersion
  if ($v -notlike '15.30*') { throw "WRONG SYSMON $v" }
  & $x.FullName -accepteula -i sysmonconfig.xml 2>&1 |
    ForEach-Object { "$_" }
  Start-Sleep 60
  fltmc filters | Select-String SysmonDrv
  Get-Service Sysmon64, SysmonDrv, NTDS, Kdc |
    ft Name, Status
  $l = 'Microsoft-Windows-Sysmon/Operational'
  Get-WinEvent $l -MaxEvents 2000 |
    Group-Object Id | ft Name, Count
}
```

Want `Configuration file validated`, `Sysmon service installed and started successfully`, the
driver listed, all four services `Running`, and event IDs past the stock `1, 2, 5, 6`. Sysmon
writes its progress to standard error, so a `RemoteException` line among the output is
expected.

## 5. Agent, installed without the password — [DC]

Sysmon now records this command line. It carries no password.

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  $a = '/i', 'C:\lab\install\wazuh-agent-4.14.11-1.msi',
    '/qn', '/norestart',
    'WAZUH_MANAGER=<soc-ip>',
    'WAZUH_AGENT_NAME=DC01',
    'WAZUH_AGENT_GROUP=phase-c-windows',
    'WAZUH_PROTOCOL=tcp',
    '/l*v', 'C:\lab\install\wazuh-install.log'
  $p = Start-Process msiexec.exe $a -Wait -PassThru
  "msiexec exit: $($p.ExitCode)"
  cd 'C:\Program Files (x86)\ossec-agent'
  (Select-String ossec.conf -Pattern '<address>|<port>',
    '<protocol>|<agent_name>|<groups>').Line
  Start-Service WazuhSvc
  Start-Sleep 25
  (Select-String ossec.log -Pattern 'password',
    'Unable to add agent', 'Valid key').Line
  Stop-Service WazuhSvc
  "client.keys bytes: $((Get-Item client.keys).Length)"
}
```

Want exit `0`; `<soc-ip>`, `1514`, `tcp`, `DC01` and `phase-c-windows` read back (MSI property
names are case-sensitive, and a mistyped one is dropped while `msiexec` still returns 0);
`Invalid password. Unable to add agent (from manager)`; and `client.keys` at 0 bytes.

**If it says `Valid key` here, stop.** Anything on the range could register into the SIEM.

## 6. The password, in as a file — [MAC], [WIN], [DC]

Two hops, as on SRV01. **[MAC]:**

```bash
B='~/talonsoclab/deploy/soc-recon/wazuh/authd.pass'
scp -3 "soc-host:$B" win-endpoint:C:/lab/authd.pass
```

**[WIN]**, in the host window. The host's copy is deleted the moment it is in the VM, and the
two files are compared as hashes, so the password is never shown:

```powershell
$p = 'C:\lab\authd.pass'
$h = (Get-FileHash $p).Hash
$o = 'C:\Program Files (x86)\ossec-agent'
$s = New-PSSession -VMName dc01 -Credential $c
Copy-Item $p "$o\authd.pass" -ToSession $s
Remove-Item $p
Invoke-Command $s -ArgumentList $o, $h {
  param($o, $h)
  cd $o
  "same file: $((Get-FileHash authd.pass).Hash -eq $h)"
  Start-Service WazuhSvc
  Start-Sleep 30
  "client.keys bytes: $((Get-Item client.keys).Length)"
  (Select-String ossec.log -Pattern 'Valid key',
    'Connected to the server').Line
}
Remove-PSSession $s
"left on the host: $(Test-Path $p)"
```

Want `same file: True`, `client.keys` non-zero, `(4102): Connected to the server
([<soc-ip>]:1514/tcp)`, and `left on the host: False`.

## 7. Verify from the manager — [BOX]

```bash
cd ~/talonsoclab/deploy/soc-recon
M="docker compose exec -T wazuh.manager"
$M /var/ossec/bin/agent_control -l < /dev/null
$M /var/ossec/bin/agent_groups -l < /dev/null
$M md5sum /var/ossec/etc/shared/phase-c-windows/merged.mg < /dev/null
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.system.providerName:*Sysmon*'
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.system.channel:Security'
```

Then the agent's own view, by the ID the first line gave it:

```bash
$M /var/ossec/bin/agent_control -i <agent-id> < /dev/null
```

Want `DC01` `Active`, the group count up by one, the agent's **Shared file hash** equal to the
`merged.mg` md5, and both indexer counts non-zero. The Sysmon count is the same collapsing
probe as SRV01. The Security count is new: a DC writes Security events every minute, so a 0
after ten minutes means the agent's default `Security` collector is down.

## 8. Test events — [DC], [BOX]

One block sends both: `whoami /all` for the Sysmon path, and a fresh Kerberos service ticket
for the Security path. The DC is the KDC, so every service ticket it issues is a Security
event 4769 on DC01, and stock rule 60106 (level 3) takes a successful one.

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  whoami /all | Out-Null
  klist purge
  klist get cifs/DC01.<domain>
}
```

Want `Ticket(s) purged!`, then a ticket for `cifs/DC01.<domain>`. `klist get` works inside a
PowerShell Direct session; if it ever errors, run the two `klist` lines in the DC's console.

```bash
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+rule.id:100411'
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.system.eventID:4769+AND+rule.id:60106'
```

Want `1` or more on each within a minute or two. The first proves Sysmon EID 1 → eventchannel
collector → agent → TCP 1514 → the custom rule pack → indexer. The second proves the KDC's
audit → Security channel → the agent's stock collector → stock rule → indexer.

## 9. What a domain controller adds — read only — [DC], [BOX]

Nothing in this section changes the DC. It records what a defender will be working with.

### 9a and 9d. Audit policy and clock, as Windows set them

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  auditpol /get /category:"Account Logon"
  auditpol /get /category:"DS Access"
  auditpol /get /subcategory:"Certification Services"
  certutil -getreg CA\AuditFilter
  Get-WinEvent -MaxEvents 3 -FilterHashtable @{
    LogName = 'Security'; Id = 4768 } |
    ft TimeCreated, Id
  w32tm /query /source
}
```

Record every line in section 11. Nothing earlier in the build named an audit setting, so these
are this build's DC defaults. The 4768 lines feed 9b. The clock source bears on time-sensitive
detections later, so it is recorded and left alone.

### 9b. What reaches the indexer, and what stops at the manager

The agent's stock `Security` collector drops a fixed list of noisy event IDs: `5145, 5156,
5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152, 5157`. None of `4662, 4768, 4769,
4771, 4886, 4887, 4888` is in it, so the agent ships the DC's interesting events.

The manager is the filter that matters. It indexes only alerts at level 3 or more
(`log_alert_level` 3, `logall` off). In Wazuh's stock Windows rules, a Security event with no
rule of its own falls to `60103` (audit success, level **0**, dropped) or `60104` (audit
failure, level 5, kept):

| Event | What it is | Stock rule | Indexed? |
|---|---|---|---|
| 4769 success | service ticket issued | 60106, level 3 | yes (section 8) |
| 4769 failure | service ticket refused | 60131, level 5 | yes |
| 4768 success | ticket-granting ticket issued | none, so 60103, level 0 | **no** |
| 4771 | Kerberos pre-auth failed | none, so 60104, level 5 | yes, as a generic failure |
| 4662 success | directory object access (DCSync's footprint) | none, so 60103, level 0 | **no** |
| 4886 / 4887 | CA request received / issued | none, and not logged until the CA audits them | **no** |

Prove the 4768 row rather than trust it. 9a read the events on the DC. On **[BOX]**:

```bash
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.system.eventID:4768'
```

Want `0` here and 4768 rows on the DC. A DC event that is on the DC and not in the SIEM is the
gap. Closing it is a rule-pack job, tested with the logtest kit, not this runbook's.

### 9c. Volume, after an hour

On **[BOX]**, each new agent's top rules for one hour with nobody using the range. Pick a
window that starts after the last test event, written in UTC as `2026-12-20T17:25:00Z`. `bin/idx` already sends the JSON content type;
adding a second `-H` header makes the indexer refuse the request.

```bash
for a in DC01 SRV01; do
  echo "== $a"
  bin/idx '/wazuh-alerts-*/_search?size=0' --data-binary @- <<EOF
{"query":{"bool":{"filter":[{"term":{"agent.name":"$a"}},
 {"range":{"timestamp":{"gte":"<start-utc>","lt":"<end-utc>"}}}]}},
 "aggs":{"r":{"terms":{"field":"rule.id","size":10}}}}
EOF
  echo
done
```

On **[DC]**, the same hour's Sysmon events by ID, and the agent's buffer:

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  $q = @{ LogName = 'Microsoft-Windows-Sysmon/Operational'
    StartTime = (Get-Date).AddHours(-1) }
  Get-WinEvent -FilterHashtable $q |
    Group-Object Id | Sort-Object Count -Descending |
    ft Name, Count
  $l = 'C:\Program Files (x86)\ossec-agent\ossec.log'
  Select-String $l -Pattern 'buffer' | Select-Object -Last 5
}
```

Want no `buffer` lines. Expect 60106 high in the list: every machine account's service ticket
is a level 3 alert. That is the likely first source of DC noise, ahead of Sysmon, and it
is a tuning decision for the noise baseline.

## 10. Clean up — [DC], [BOX]

```powershell
Invoke-Command -VMName dc01 -Credential $c {
  cd C:\lab\install
  Remove-Item Sysmon-15.22, Sysmon-15.22.zip -Recurse
  (Get-ChildItem).Name
  cd 'C:\Program Files (x86)\ossec-agent'
  Remove-Item authd.pass
  Restart-Service WazuhSvc
  Start-Sleep 30
  "password file: $(Test-Path authd.pass)"
  Get-Service WazuhSvc, Sysmon64, NTDS, Kdc, DNS,
    Netlogon, CertSvc | ft Name, Status, StartType
  (Select-String ossec.log -Pattern 'ERROR',
    'Operational', '4102' |
    Select-Object -Last 12).Line
  $q = @{ Id = 1
    LogName = 'Microsoft-Windows-Sysmon/Operational' }
  $n = @(Get-WinEvent -FilterHashtable $q |
    ? Message -match 'REGISTRATION_PASSWORD').Count
  "password on a command line: $n"
}
```

Want no 15.22 left, `password file: False`, all seven services `Running`, the agent's log
naming `Microsoft-Windows-Sysmon/Operational` as analyzed with no new error, and `0`. 15.22 is
removed so it can never be the one installed by mistake on a rebuild. The password is read
only at enrollment, and default ACLs leave the file readable by local users on a host that is
about to get weaknesses planted on purpose.

On **[BOX]**, `agent_control -l` once more (still `Active`), and the anti-check:

```bash
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.eventdata.commandLine:*whoami*'
bin/idx '/wazuh-alerts-*/_count?q=agent.name:DC01+AND+data.win.eventdata.commandLine:*REGISTRATION_PASSWORD*'
```

Want `1` or more, then `0`. The field has to be named: the index does not search command lines
by default, so a bare `REGISTRATION_PASSWORD` reads `0` even after a leak. The `whoami` line is
the control. If it does not read `1` or more, the `0` under it means nothing.

## Acceptance

- [x] Agent `DC01` **Active** on 4.14.11, from `agent_control -l`
- [x] Data path: `(4102): Connected to the server ([<soc-ip>]:1514/tcp)`
- [x] Group read **server-side**, count up by one, same group as SRV01; the agent's shared file hash equals `merged.mg`
- [x] Sysmon **15.30** from SRV01's zip, hash equal on SRV01, the host and DC01; binary signature `Valid`
- [x] Pinned sysmon-modular config; event IDs beyond the stock four
- [x] `SysmonDrv` loaded; `Sysmon64` and `WazuhSvc` Running/Automatic
- [x] DC services (`NTDS`, `DNS`, `Kdc`, `Netlogon`, `CertSvc`) still `Running` after both installs
- [x] Sysmon-provider and Security-channel docs for DC01 queryable in the indexer
- [x] Rule `100411` alert from DC01 after `whoami /all`
- [x] Rule `60106` alert for a 4769 from DC01 after `klist get`
- [x] Audit policy, `AuditFilter`, the 4768 gap, the indexed hour and the time source recorded in section 11
- [ ] The DC-side half of 9c: an hour of Sysmon events by ID, and the agent's buffer
- [x] Negative control: enrollment refused `(from manager)` without the password
- [x] Anti: no indexed command line contains `REGISTRATION_PASSWORD`; the control reads 1 or more
- [ ] Anti: the DC's own Sysmon log covers the agent's install command (it cannot on this run; section 11)
- [x] Anti: `authd.pass` removed from DC01 and the host; the host's staging file gone; no 15.22 on DC01

## 11. What it showed here

Sections 1 and 2:

- **The manager was at 4.14.11 and its password file was clean:** `SAME`, and a single `\n`.
- **The DC was healthy before anything went in:** both agent ports `True`, the five DC services
  `Running`, no Sysmon or agent service, and the config hash equal to the pin.

Sections 3 and 4:

- **The install block refused the wrong Sysmon.** Run before the swap, it stopped at
  `WRONG SYSMON 15.22`, before anything was installed. The swap had not been run yet.
- **`Sysmon.zip` 15.30:** SHA-256
  `87B176C29E4BE8A943136D5EEC5FF1A2BC0089778722597B6D67CAF1317DD2E1`, equal on SRV01 and DC01.
  The binary inside is `15.30.0.0`, signature `Valid`. It is the same hash runbook 06 staged on the
  workstation.
- **Sysmon came up clean:** config validated (schema 4.90), driver at altitude 385201, and
  within a minute event IDs 3, 4, 11, 13, 16 and 22. `NTDS` and `Kdc` stayed `Running`.

Section 5:

- **The agent went in before Sysmon,** by a slip in the order: section 5 was run while
  section 4 had not run yet. Sysmon was installed right after, and the rest followed the
  order. The install command carried no password, and the MSI properties read back right, but
  the DC's Sysmon log holds no record of that command. On SRV01 and the workstation the order
  held.
- **Enrollment was refused three times** without the password, `(from manager)`, and
  `client.keys` stayed at 0 bytes.

Sections 6 and 7:

- **Enrolled on the first try with the file:** `same file: True`, `Valid key received`, then
  `Connected to the server` 20 seconds later. Nothing was left on the host.
- **From the manager:** `DC01` Active on 4.14.11 in `phase-c-windows`, beside SRV01. Its shared
  file hash equals the manager's `merged.mg`. 25 Sysmon and 13 Security alerts were indexed within
  90 seconds of enrollment.

Section 8:

- **`klist get` worked inside PowerShell Direct.** It returned a ticket-granting ticket and the
  `cifs` service ticket, both AES-256.
- **Rule 100411 fired once, and 60106 on a 4769 fired three times** at the first read, five a
  few minutes later. The Security path works end to end.

Section 9:

- **Audit policy (9a).** `Success` only: Kerberos Service Ticket Operations, Kerberos
  Authentication Service, Credential Validation and Directory Service Access. `No Auditing`:
  Other Account Logon Events, Directory Service Changes, Directory Service Replication, Detailed
  Directory Service Replication and Certification Services.
- **`AuditFilter` does not exist** under the CA's registry key. `certutil -getreg` answers
  `0x80070002` (file not found), not `0`. With Certification Services also at `No Auditing`,
  the CA logs no 4886, 4887 or 4888.
- **The 4768 gap is real.** Three 4768 events on the DC, `0` in the indexer.
- **An idle hour (9c), read in the indexer.** 324 alerts from DC01 against 15 from SRV01 in
  the same hour. 312 of the 324 are two stock rules: 60137 (logoff, 170) and 60106 (logon
  success, 142). At that rate the DC makes about 7,800 alerts a day. Muting 60106 outright
  would also hide the 4769 service tickets that section 8 proved, so tuning has to split them.
  The DC-side half of 9c (Sysmon by ID, the buffer) was not read on this run.
- **Clock (9d):** `VM IC Time Synchronization Provider`. The Hyper-V host's clock sets the
  domain's time.

Section 10:

- **Clean:** no 15.22 left, `password file: False`, all seven services `Running`/`Automatic`,
  the agent's log naming both group channels as analyzed after the restart with no new error.
- **Password anti-check:** `0` indexed command lines with the property against a `whoami`
  control of `1`, and `0` in the DC's Sysmon log, with the limit section 5 names.

---

**Open, not decided here:**

- **CA auditing.** Detecting certificate abuse needs 4886, 4887 and 4888. Two halves, neither
  done: the DC must log them, and the manager must keep them (a rule at level 3 or more, since
  `logall` is off). The logging half, when it is chosen, changes a default and goes in the
  weakness manifest like the others:

  ```powershell
  auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable
  certutil -setreg CA\AuditFilter 127
  Restart-Service CertSvc
  ```

- **The 4768 and 4662 gap** (9b). A rule pack change, tested with the logtest kit.
- **The DC's time source** (9d).
- **60106 noise** from machine-account logons (9c), for the noise baseline, without losing 4769.
