# The member server's and workstation's sensors: Sysmon and the Wazuh agent on SRV01 and WS01

> **What this does:** puts the range's own agent group on the manager, installs Sysmon 15.30
> with the pinned sysmon-modular config and the Wazuh 4.14.11 agent on `SRV01`, enrolls it
> against the passworded `authd`, and proves the result from the **manager**, not from the
> server. The workstation gets the same steps under its own name (section 9).
>
> **Why it matters for a SOC:** a member server with no sensor is a blind spot exactly where
> stolen credentials get used. This is the step that makes the range's victims visible, and
> it has the same silent failures as Phase A runbook 04: wrong group, stock Sysmon
> config, UDP against a TCP listener, or a password that looks right and isn't.
>
> It follows [Phase A runbook 04](../../phase-a-foundation/runbooks/04-windows-agent-sysmon.md)
> and differs where a fenced Server Core VM differs from the Dell: no SSH into the VM, no way
> out to the internet, and every command reaches the VM over PowerShell Direct from the host.
>
> Steps are tagged **[MAC]**, **[BOX]** (the SOC host), **[WIN]** (the Hyper-V host) and
> **[SRV]**. Real names and addresses are placeholders: `<soc-ip>`, `<netbios-name>` and
> `<local-admin>`. `soc-host` and `win-endpoint` are SSH host names on the Mac.
>
> **Prerequisites:** [runbook 05](05-member-server.md) complete. Its section 7a staged the
> MSI, `Sysmon.zip` and the config in `C:\lab\install` on SRV01, and its fence already allows
> the SOC host's 1514 and 1515. How agent groups work on this manager is in the
> [group README](../../deploy/soc-recon/wazuh/shared/README.md).
>
> **Run in full 2026-12-20, by hand, one section at a time.** Section 10 records what each
> step showed.

---

## 0. The order, and why it is this order

| Step | Why here |
|---|---|
| 0a. The range's group | an agent enrolled into a missing group sends no Sysmon |
| 1. Preflight, manager side | every check fails before the one it would otherwise mask |
| 1b. Swap the agent installer | the staged 4.14.9 is older than the manager |
| 2. Preflight, server side | ports, nothing installed yet, the files are the pinned ones |
| 3. Sysmon | so the agent's install command line is recorded by a live sensor |
| 4. Agent, without the password | negative control: authd must refuse it |
| 5. Password in as a file | never on a command line, never displayed |
| 6. Verify from the manager | the server reporting itself healthy is what must not be trusted |
| 7. Test event and clean up | one alert with a known rule ID proves the whole path |
| 8. Anti-check | the password never reached a command line |
| 9. The workstation | the same steps, in one pass |

**Run each VM command from the host.** Every block below for SRV01 is one
`Invoke-Command -VMName` from an administrator PowerShell window on **[WIN]**, so a block
can't land in the wrong window. Set the credential once per window:

```powershell
$c = Get-Credential <netbios-name>\Administrator
```

Run that line on its own. A pasted block after it would be swallowed by the prompt.

**No backslash-star in a path.** `C:\lab\install\*.msi` can lose its backslash on the way
from a rendered page to the terminal, and the command then matches nothing and prints
nothing. The blocks here use `Get-ChildItem -Filter` instead.

## 0a. Put the range's group on the manager — [MAC], [BOX]

The range gets its own group, `phase-c-windows`, so its noise and its tuning never touch the
Phase A desktop. It collects Sysmon and Defender on top of the Security, System and
Application logs every Windows agent already sends. A typo in a group name is not rejected:
the agent silently lands in `default` and sends no Sysmon at all.

On **[MAC]**, before the commit, Wazuh's own checker reads every group's file in a throwaway
container on the box and writes the receipt the pre-commit hook asks for:

```bash
bun tools/agentconf-check.ts
```

Want `PASS` for all four groups. A warning that `phase-a-linux` cannot find its CIS policy is
expected: the checker is given only `agent.conf`. Commit the config with the new receipt, and
push.

On **[BOX]**, read the state first:

```bash
cd ~/talonsoclab/deploy/soc-recon
ls state/tier2/HOLD                                        # want: No such file
docker compose exec -T wazuh.manager /var/ossec/bin/agent_control -l < /dev/null
```

While a backup hold stands, no start copies anything. Write down the agents that read `Active`.

```bash
git pull --ff-only
docker compose up -d --force-recreate wazuh.manager
sleep 60
docker compose logs --since 3m wazuh.manager \
  | grep -E "Identified Wazuh|0-wazuh-init: exited"
```

Want `0-wazuh-init: exited 0`. The new folder arrives owned by root, and the manager cannot
write its merged file there until it is handed over, once:

```bash
G=/var/ossec/etc/shared/phase-c-windows
M="docker compose exec -T wazuh.manager"
$M chown -R wazuh:wazuh $G < /dev/null
$M chmod 770 $G < /dev/null
$M touch $G/agent.conf < /dev/null
```

**The `touch` matters.** The manager builds a new group's `merged.mg` once, when it first
sees the group, and that try fails on the root-owned folder. It tries again only when a file
in the folder changes its time, and neither `chown` nor `chmod` does that. Without the
`touch` the group sits there with no `merged.mg` and no new error either.

Wait a minute, then:

```bash
$M ls -la $G < /dev/null
$M /var/ossec/bin/verify-agent-conf < /dev/null
$M /var/ossec/bin/agent_groups -l < /dev/null
$M /var/ossec/bin/agent_control -l < /dev/null
```

Want `agent.conf` and `merged.mg` as `wazuh:wazuh`, an `OK` for every group,
`phase-c-windows (0)`, and the same agents `Active` as before.

## 1. Preflight, manager side — [BOX]

```bash
cd ~/talonsoclab/deploy/soc-recon
M="docker compose exec -T wazuh.manager"
$M /var/ossec/bin/wazuh-control info < /dev/null              # want 4.14.11
ls -l wazuh/authd.pass                                        # a FILE, 33 bytes
$M cat /var/ossec/etc/authd.pass < /dev/null \
  | cmp - wazuh/authd.pass && echo SAME
tr -d "[:graph:]" < wazuh/authd.pass | od -c
```

Want the manager at `4.14.11` (the agent must never be newer; [Phase A runbook 05](../../phase-a-foundation/runbooks/05-wazuh-agent-update.md)), `SAME`,
and a single `\n`. `cmp` compares the host file with the one `authd` loaded and prints
nothing of either. The `tr` deletes every printable character first, so no password
character reaches the terminal; anything left beyond one `\n` (a `\r`, a space, a BOM) is a
password that looks right and isn't.

## 1b. Swap the staged agent installer — [WIN]

SRV01 and the DC both hold the 4.14.9 installer, and neither can fetch a newer one. The host
fetches it into a staging folder and copies it in over PowerShell Direct. Both VMs must be
running. The staging folder is not the host's own `C:\lab\install`: the host is a Phase A
endpoint and keeps its own installers there.

```powershell
$d = 'C:\lab\stage'
$u = 'https://packages.wazuh.com/4.x/windows'
$f = 'wazuh-agent-4.14.11-1.msi'
New-Item -ItemType Directory $d -Force | Out-Null
cd $d
curl.exe -LO "$u/$f"
(Get-FileHash $f).Hash
(Get-AuthenticodeSignature $f).Status
```

Want `Valid` and this hash. If either differs, stop:

`6927D6579A87C8AD2DE09DEC99BFBFB233271260BC670FBA6199555313EBBB4B`

```powershell
$src = "C:\lab\stage\$f"
foreach ($vm in 'srv01','dc01') {
  $s = New-PSSession -VMName $vm -Credential $c
  Copy-Item $src 'C:\lab\install' -ToSession $s
  Remove-PSSession $s
}
foreach ($vm in 'srv01','dc01') {
  Invoke-Command -VMName $vm -Credential $c {
    hostname
    Get-ChildItem C:\lab\install -Filter *.msi |
      Get-FileHash | Format-List Hash, Path
  }
}
```

Want both files on each VM, with the 4.14.11 one at the hash above. Then remove the old one,
and the staging folder:

```powershell
cd C:\lab
foreach ($vm in 'srv01','dc01') {
  Invoke-Command -VMName $vm -Credential $c {
    cd C:\lab\install
    Remove-Item wazuh-agent-4.14.9-1.msi
    "$(hostname): $((Get-ChildItem -Filter *.msi).Name)"
  }
}
Remove-Item C:\lab\stage -Recurse
```

## 2. Preflight, server side — [WIN], [SRV]

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  foreach ($p in 1514, 1515) {
    $t = Test-NetConnection <soc-ip> -Port $p
    "${p}: $($t.TcpTestSucceeded)"
  }
  Get-Service Sysmon64, WazuhSvc -ea 0
  cd C:\lab\install
  (Get-FileHash sysmonconfig.xml).Hash
  $x = Get-Item Sysmon\Sysmon64.exe
  $x.VersionInfo.FileVersion
  (Get-AuthenticodeSignature $x).Status
}
```

Want `True` twice, no services, the config at
`4516404FA30EE87CEA558567820CDC78863CC4AB07889519E49EAC3CCA92E0D2`, Sysmon `15.30`, and the
signature `Valid`.

Both ports, as in Phase A: 1515 alone registers the agent and parks it at `Never connected`.

**No PowerShell 7 here.** Phase A installed it because 5.1's `-Encoding utf8` writes a BOM into
the password file. Here the file is copied byte for byte in section 5 and never written by a
cmdlet, so 5.1 is fine, and the way out it would need is closed.

## 3. Sysmon — [SRV]

Hash-gate the config so an unreviewed ruleset can never load, then install:

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  cd C:\lab\install
  $w = '4516404FA30EE87CEA558567820CDC78' +
       '863CC4AB07889519E49EAC3CCA92E0D2'
  $g = (Get-FileHash sysmonconfig.xml).Hash
  if ($g -ne $w) { throw 'CONFIG HASH MISMATCH' }
  .\Sysmon\Sysmon64.exe -accepteula -i sysmonconfig.xml 2>&1 |
    ForEach-Object { "$_" }
}
```

Want `Configuration file validated` and `Sysmon service installed and started successfully`.
Sysmon writes its banner to the error stream, and over remoting that shows as a
`RemoteException` line at the top. That line is expected. The `ForEach-Object` turns each line
back into plain text.

### Verify by what it emits

Give it two minutes, then:

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  fltmc filters | Select-String SysmonDrv
  Get-Service Sysmon64, SysmonDrv |
    ft Name, Status, StartType
  $l = 'Microsoft-Windows-Sysmon/Operational'
  Get-WinEvent $l -MaxEvents 2000 |
    Group-Object Id | ft Name, Count
}
```

Want the driver loaded, `Sysmon64` Running/Automatic and `SysmonDrv` Running/Boot, and event
IDs past the stock `1, 2, 5, 6`. Seeing 3, 11 or 13 is enough to prove the modular config is
live.

## 4. Agent, installed without the password — [SRV]

Sysmon now records Event ID 1 with full command lines, so this install is captured. That is
the point: it carries no password.

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  $a = '/i', 'C:\lab\install\wazuh-agent-4.14.11-1.msi',
    '/qn', '/norestart',
    'WAZUH_MANAGER=<soc-ip>',
    'WAZUH_AGENT_NAME=SRV01',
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

Read the properties back: MSI property names are case-sensitive, and a mistyped one is dropped
while `msiexec` still returns 0. Want exit `0`, then `<soc-ip>`, `1514`, `tcp`, `SRV01`,
`phase-c-windows`, then:

```
INFO: No authentication password provided
ERROR: Invalid password. Unable to add agent (from manager)
```

and `client.keys bytes: 0`. `(from manager)` means authd refused it. **If it says
`Valid key` here, stop:** anything on the range could register into the SIEM.

## 5. The password, in as a file — [MAC], [WIN], [SRV]

The VM has no SSH and the fence keeps it off the LAN, so the file goes in two hops: SOC host to
the Hyper-V host by `scp -3`, then into the VM over PowerShell Direct. Neither hop puts the
value on a command line or a screen.

**[MAC]:**

```bash
B='~/talonsoclab/deploy/soc-recon/wazuh/authd.pass'
scp -3 "soc-host:$B" win-endpoint:C:/lab/authd.pass
```

It lands in `C:\lab`, outside the host's own `C:\lab\install`, and is deleted on the next line
that runs on the host after the copy.

**[WIN]:**

```powershell
$p = 'C:\lab\authd.pass'
$h = (Get-FileHash $p).Hash
$o = 'C:\Program Files (x86)\ossec-agent'
$s = New-PSSession -VMName srv01 -Credential $c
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

Want `same file: True`, `client.keys` non-zero, `Valid key received` and
`(4102): Connected to the server ([<soc-ip>]:1514/tcp)`, then `left on the host: False`. The
hash is compared, never printed. With section 1's `SAME`, the box file, the container's copy
and the VM's copy are one file, which rules out the whole "Invalid password against a
correct-looking password" class.

## 6. Verify from the manager — [BOX]

```bash
cd ~/talonsoclab/deploy/soc-recon
M="docker compose exec -T wazuh.manager"
$M /var/ossec/bin/agent_control -l < /dev/null       # want SRV01 ... Active
$M /var/ossec/bin/agent_groups -l < /dev/null        # phase-c-windows up by one
$M /var/ossec/bin/agent_control -i <agent-id> < /dev/null
$M md5sum /var/ossec/etc/shared/phase-c-windows/merged.mg < /dev/null
bin/idx '/wazuh-alerts-*/_count?q=agent.name:SRV01+AND+data.win.system.providerName:*Sysmon*'
```

`<agent-id>` is SRV01's ID from the first line. Read the group **server-side**: the agent's own
`ossec.conf` only says what it asked for. Want `Active` on `Wazuh v4.14.11`, the group count up
by one, the agent's `Shared file hash` equal to the `md5sum` of `merged.mg`, and a non-zero
Sysmon count.

A hash match is delivery, not acceptance. Acceptance is in the agent's own log, read in
section 7: it names the group's two channels as analyzed, with no config error.

A non-zero Sysmon count is the collapsing probe again. It cannot be true unless enrollment,
group, `merged.mg` delivery, the Sysmon config and TCP are all right at once.

## 7. Test event and clean up — [SRV], [BOX]

One command with a known rule behind it. Rule `100411` (EID 1 pack, level 10) fires on
`whoami /all`. The same block then removes the password file, which is read only at
enrollment, and reads the agent's own log:

```powershell
Invoke-Command -VMName srv01 -Credential $c {
  whoami /all | Out-Null
  Start-Sleep 20
  cd 'C:\Program Files (x86)\ossec-agent'
  Remove-Item authd.pass
  Restart-Service WazuhSvc
  Start-Sleep 30
  "password file: $(Test-Path authd.pass)"
  Get-Service WazuhSvc, Sysmon64 |
    ft Name, Status, StartType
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

Want `password file: False`, both services Running/Automatic, `Analyzing event log` lines for
`Sysmon/Operational` and `Windows Defender/Operational`, no `ERROR` after enrollment, and `0`.
Default ACLs leave the password file readable by local users on a host that is about to get
weaknesses planted on purpose, so it does not stay.

On **[BOX]**:

```bash
bin/idx '/wazuh-alerts-*/_count?q=agent.name:SRV01+AND+rule.id:100411'
```

Want `1` or more within a minute or two. That one alert proves Sysmon EID 1 → eventchannel
collector → agent → TCP 1514 → manager decoder → the custom rule pack → indexer. Then look for
it in the dashboard under **Threat Hunting** with the agent filtered to `SRV01`.

## 8. Anti-check — [BOX]

No indexed command line carries the password property:

```bash
bin/idx '/wazuh-alerts-*/_count?q=agent.name:SRV01+AND+data.win.eventdata.commandLine:*whoami*'
bin/idx '/wazuh-alerts-*/_count?q=agent.name:SRV01+AND+data.win.eventdata.commandLine:*REGISTRATION_PASSWORD*'
```

Want `1` or more, then `0`. The field has to be named: the index does not search command lines
by default, so a bare `REGISTRATION_PASSWORD` reads `0` even after a leak. The `whoami` line is
the control. If it does not read `1` or more, the `0` under it means nothing.

The index holds only events that raised an alert, which is why section 7 also counts the
sensor's own log on the VM.

## 9. The workstation — [WIN], [WS]

`WS01` ([runbook 06](06-workstation.md)) runs the same steps with its own name and its local
administrator, `ws01\<local-admin>`, since the domain Administrator is not used on it after the
join. Its files are the three SRV01 holds, copied in by runbook 06, so section 1b is not
needed. Sysmon and the agent go in as one block, Sysmon first:

```powershell
$w = Get-Credential ws01\<local-admin>
```

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  $ErrorActionPreference = 'Stop'
  cd C:\lab\install
  $g = (Get-FileHash sysmonconfig.xml).Hash
  if ($g -ne ('4516404FA30EE87CEA558567820CDC78' +
    '863CC4AB07889519E49EAC3CCA92E0D2')) {
    throw 'CONFIG HASH MISMATCH' }
  $x = Get-Item Sysmon\Sysmon64.exe
  "$((Get-AuthenticodeSignature $x).Status)"
  $ErrorActionPreference = 'Continue'
  & $x.FullName -accepteula -i sysmonconfig.xml 2>&1 |
    ForEach-Object { "$_" } |
    Select-String 'validated', 'started'
  $ErrorActionPreference = 'Stop'
  Get-Service Sysmon64, SysmonDrv | ft Name, Status
  $a = '/i', 'C:\lab\install\wazuh-agent-4.14.11-1.msi',
    '/qn', '/norestart',
    'WAZUH_MANAGER=<soc-ip>',
    'WAZUH_AGENT_NAME=WS01',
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

The `Stop` setting means a failed hash gate leaves the agent uninstalled, so the order holds.
Want what sections 3 and 4 want, with `WS01`.

Then section 5's `scp -3`, and one block that enrolls, raises the test event and cleans up:

```powershell
$p = 'C:\lab\authd.pass'
$h = (Get-FileHash $p).Hash
$o = 'C:\Program Files (x86)\ossec-agent'
$s = New-PSSession -VMName ws01 -Credential $w
Copy-Item $p "$o\authd.pass" -ToSession $s
Remove-Item $p
Invoke-Command $s -ArgumentList $o, $h {
  param($o, $h)
  cd $o
  "same file: $((Get-FileHash authd.pass).Hash -eq $h)"
  Start-Service WazuhSvc
  Start-Sleep 45
  "client.keys bytes: $((Get-Item client.keys).Length)"
  whoami /all | Out-Null
  Start-Sleep 30
  Remove-Item authd.pass
  Restart-Service WazuhSvc
  Start-Sleep 30
  "password file: $(Test-Path authd.pass)"
  Get-Service WazuhSvc, Sysmon64 |
    ft Name, Status, StartType
  (Select-String ossec.log -Pattern 'ERROR', 'Valid key',
    'Operational', '4102').Line
  $q = @{ Id = 1
    LogName = 'Microsoft-Windows-Sysmon/Operational' }
  $n = @(Get-WinEvent -FilterHashtable $q |
    ? Message -match 'REGISTRATION_PASSWORD').Count
  "password on a command line: $n"
}
Remove-PSSession $s
"left on the host: $(Test-Path $p)"
```

Then sections 6, 7 (the `[BOX]` count) and 8 on **[BOX]**, with `WS01` for `SRV01`.

## Acceptance

- [x] Agent `SRV01` **Active** on 4.14.11, from `agent_control -l`
- [x] Data path: `(4102): Connected to the server ([<soc-ip>]:1514/tcp)`
- [x] Group read **server-side**, count up by one; the agent's shared file hash equals `merged.mg`
- [x] The agent's own log names both group channels as analyzed, with no config error
- [x] Sysmon 15.30 + sysmon-modular; event IDs beyond the stock four
- [x] `SysmonDrv` loaded; services Running/Automatic and Running/Boot
- [x] Sysmon-provider docs for SRV01 queryable in the indexer
- [x] Rule `100411` alert from SRV01 after `whoami /all`
- [x] Negative control: enrollment refused `(from manager)` without the password
- [x] Anti: no command line, indexed or in SRV01's Sysmon log, contains `REGISTRATION_PASSWORD`; the control reads 1 or more
- [x] Anti: `authd.pass` removed from SRV01 and from the Hyper-V host; agent still Active
- [x] The same lines for `WS01`

## 10. What it showed here

Section 0a:

- **The config checker passed all four groups,** with the expected CIS warning on
  `phase-a-linux`.
- **The recreate came back clean:** `0-wazuh-init` and `2-manager` exited 0, every agent was
  `Active` again, and `phase-c-windows (0)` was listed.
- **The new group needed the `touch`.** The manager logged one `Permission denied` on
  `phase-c-windows/merged.mg` at start. After the `chown` and `chmod` there was still no
  `merged.mg` four minutes later, and no new error. After the `touch` it appeared within
  seconds, 736 bytes, holding the committed config. The group README now carries the same
  step.

Sections 1 and 1b:

- **`SAME`, and a single `\n`.**
- **The 4.14.11 installer matched its pin** on the host and on both VMs, signature `Valid`.
- **One hash read printed nothing.** `C:\lab\install\*.msi` arrived in the terminal as
  `install*.msi`, which matches no file. Rerun with `-Filter`, it listed both installers. That
  is why no block here puts a backslash before a star.

Sections 2 and 3:

- **Both agent ports `True`** from SRV01; nothing installed; config, version and signature as
  pinned.
- **Sysmon installed in two seconds** and listed each step with a time stamp: the binary
  copied to `C:\Windows`, the driver at altitude 385201, the config's SHA-256 recorded.
- **Event IDs 1, 3, 4, 7, 11, 12, 13, 16, 17, 22 and 26** within two minutes, on an idle
  Server Core box.

Sections 4 and 5:

- **All five properties read back.** `msiexec` exited 0.
- **Refused three times,** five and ten seconds apart, each `(from manager)`, and
  `client.keys` stayed at 0 bytes. The manager's own log shows the same three refusals from
  the host's address, since the range reaches the SOC host through the host's NAT.
- **Accepted once with the file:** `same file: True`, an 80-byte `client.keys`, connected 20
  seconds after the key arrived, and nothing left on the host.

Sections 6 to 8:

- **Active on 4.14.11 in `phase-c-windows`,** shared file hash equal to `merged.mg`.
- **28 Sysmon alerts in the index 77 seconds after enrollment.** No wait was needed.
- **The agent's log names both channels** after enrollment and again after the restart, with
  no `ERROR` past the three refusals.
- **Rule 100411 fired once.** The `whoami` control read `1`, the password property `0`, and
  the VM's own Sysmon log `0`.
- **An idle hour later, SRV01 made 15 alerts.** The top rules were 92154 (6, a process loading
  the task scheduler library), then 60106, 60137, 60642 and 67022 at 2 each.

Section 9, the workstation:

- **Sysmon before the agent,** both in one block; the hash gate passed and the signature read
  `Valid`.
- **Refused three times without the password,** then enrolled with it. The first alert was in
  the index 20 seconds after enrollment, and 51 Sysmon alerts a couple of minutes later.
- **Rule 100411 fired once.** Control `1`, password `0`, and `0` in its own Sysmon log. The
  password file is gone from the VM and the host.
- **All three range VMs now sit in `phase-c-windows (3)`,** every agent `Active`.
