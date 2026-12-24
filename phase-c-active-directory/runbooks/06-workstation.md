# The workstation: where an ordinary user signs in

> **What this does:** builds a Windows 11 VM, fences it before it ever starts, patches it once
> and freezes it, stages its sensor files, closes its way out, joins it to the domain, and
> signs in as a user with no special rights.
>
> **Why it matters for a SOC:** most intrusions start at somebody's desk. A workstation's log
> is where the first bad click shows, and a normal sign-in there is what a strange one is
> compared against.
>
> Steps are tagged **[WIN]** (the Hyper-V host), **[WS]** (inside the VM, at its screen),
> **[DC]** and **[KALI]**. Real names and addresses are placeholders: `<ws-ip>`,
> `<range-gw>`, `<dc-ip>`, `<soc-ip>`, `<lan-subnet>`, `<range-subnet>`, `<router-ip>`,
> `<client-iso>`, `<public-dns>`, `<domain>`, `<netbios-name>`, `<user>` and
> `<local-admin>`.
>
> **Prerequisites:** runbooks 03 to 05 complete, and [runbook 07](07-member-server-sensors.md)
> section 1b run on `SRV01`. That section puts the 4.14.11 agent on `SRV01`, and section 7a
> here copies it from there.
>
> **Run in full 2026-12-20, by hand, one section at a time.** It follows runbook 05's
> pattern and differs where a desktop that a person uses differs from a server. Section 12
> records what each step showed.

---

## 0. The order, and what differs from the servers

The order is [runbook 05](05-member-server.md)'s: create, fence, read back, install, name,
patch and freeze, stage the files, close the way out, test the fence, join. Five things
differ:

- **It needs a TPM.** Windows 11 Setup refuses a machine without one. Hyper-V can give the VM
  a virtual one, tied to this host.
- **First start asks more questions,** and wants a network the range does not hand out.
  Section 4 covers it.
- **The evaluation lasts 90 days,** not 180. The end date goes in the image pin file.
- **Windows 11 Enterprise can turn on Credential Guard by itself** once it joins a domain. It
  keeps sign-in secrets where a credential dump cannot reach them. Section 9 reads it.
- **A person uses it.** The last step is a user's sign-in at the screen.

Every command after section 4 runs from **[WIN]** over PowerShell Direct, with
`Invoke-Command -VMName`. It reaches the VM through Hyper-V, not the network, so the fence
does not affect it. Two credentials are used:

```powershell
$c = Get-Credential <netbios-name>\Administrator
```

`$w`, the workstation's own local account, is set in section 4. Run `Get-Credential` on its
own line: it prompts, and anything pasted after it on the same paste goes into the prompt.

**Paths with a wildcard after a backslash.** A backslash followed by a star can lose its
backslash between a rendered page and a terminal. The command then matches nothing and prints
nothing. The blocks here use `Get-ChildItem -Filter` instead.

## 1. Create the VM — [WIN]

First check the image is there, under its pinned name:

```powershell
$iso = 'C:\range\iso\<client-iso>'
Test-Path $iso
```

Want: `True`. Its hash was checked against [`images.json`](../images.json) when it was
fetched. A different file means a different build: stop.

| Choice | Value | Hyper-V Manager | PowerShell |
|---|---|---|---|
| Name and folder | `ws01`, `C:\range\vm` | **Specify Name and Location** | `-Name`, `-Path` |
| Generation | 2 | **Specify Generation** | `-Generation` |
| Memory | 4,096 MB fixed | **Assign Memory** | `-MemoryStartupBytes`, `Set-VMMemory` |
| Switch | `range` | **Configure Networking** | `-SwitchName` |
| Disk | new, 64 GB | **Connect Virtual Hard Disk** | `-NewVHDPath`, `-NewVHDSizeBytes` |
| Install media | the Windows 11 ISO | **Installation Options** | `Add-VMDvdDrive`, `Set-VMFirmware` |
| TPM | on | **Settings**, **Security** | `Set-VMKeyProtector`, `Enable-VMTPM` |

### 1a. In Hyper-V Manager

**Actions**, **New**, **Virtual Machine**, with the values above, as in runbook 05 section 1a.
Do not start it. Then **Settings**: **Security**, tick **Enable Trusted Platform Module**;
**Processor** `2`; **Checkpoints**, clear **Use automatic checkpoints**; **Automatic Start
Action** **Nothing**; **Automatic Stop Action** **Shut down the guest operating system**.

### 1b. In PowerShell

```powershell
New-Item -ItemType Directory C:\range\vm\ws01 | Out-Null
$vm = @{
  Name = 'ws01'
  Generation = 2
  MemoryStartupBytes = 4GB
  NewVHDPath = 'C:\range\vm\ws01\ws01.vhdx'
  NewVHDSizeBytes = 64GB
  SwitchName = 'range'
  Path = 'C:\range\vm'
}
New-VM @vm
Set-VMProcessor ws01 -Count 2
Set-VMMemory ws01 -DynamicMemoryEnabled $false
$o = @{
  Name = 'ws01'
  AutomaticCheckpointsEnabled = $false
  AutomaticStartAction = 'Nothing'
  AutomaticStopAction = 'ShutDown'
}
Set-VM @o
Set-VMKeyProtector ws01 -NewLocalKeyProtector
Enable-VMTPM ws01
Add-VMDvdDrive ws01 -Path $iso
Set-VMFirmware ws01 -FirstBootDevice (Get-VMDvdDrive ws01)
```

The key protector locks the virtual TPM with certificates that live on this host. The VM will
not start on another one unless they are moved too.

## 2. Fence it before its first start — [WIN]

The same three rules the servers started with:

```powershell
$a = @{ VMName = 'ws01'; Direction = 'Outbound' }
$t = @{ Action = 'Allow'; Protocol = 'TCP'
  Stateful = $true; RemoteIPAddress = '<soc-ip>' }
$f = 'Add-VMNetworkAdapterExtendedAcl'
& $f @a @t -RemotePort 1514 -Weight 100
& $f @a @t -RemotePort 1515 -Weight 99
& $f @a -Action Deny -RemoteIPAddress <lan-subnet> -Weight 50
```

With these on, it can reach the SOC host's two agent ports, the range, and the internet. It
cannot reach the host's services, the router or anything else on the home LAN.

## 3. Read it back — [WIN]

```powershell
Get-VM ws01 | fl State, Generation, MemoryStartup,
  DynamicMemoryEnabled, ProcessorCount, Automatic*
(Get-VMFirmware ws01).SecureBoot
(Get-VMSecurity ws01).TpmEnabled
(Get-VMHardDiskDrive ws01).Path
(Get-VMDvdDrive ws01).Path
(Get-VMNetworkAdapter ws01).SwitchName
Get-VMNetworkAdapterExtendedAcl ws01 |
  ft Action, RemoteIPAddress, RemotePort, Weight
```

Want: `Off`, generation 2, `4294967296` bytes with dynamic memory `False`, 2 processors,
automatic checkpoints `False`, start `Nothing`, stop `ShutDown`, Secure Boot `On`, TPM `True`,
one disk under `C:\range\vm\ws01`, the ISO, one adapter on `range`, three rules.

## 4. Install Windows — [WIN], [WS]

```powershell
Start-VM ws01
vmconnect localhost ws01
```

Press a key at **Press any key to boot from CD or DVD**. If the prompt is missed, restart the
VM. In Setup: default language, install, **Windows 11 Enterprise LTSC Evaluation**, the one
64 GB disk. Let it restart by itself.

The first start asks for a region and a keyboard, then a network. The range has no DHCP server,
so the VM has no address yet. If there is no way past that page, give it one: **Shift+F10**
opens a command prompt. Short forms, since they are typed by hand:

```
netsh int ip set addr Ethernet static <ws-ip> 255.255.255.0 <range-gw>
netsh int ip set dns Ethernet static <public-dns>
```

Close the prompt and go back one page. When it asks how to sign in, pick **Sign-in options**,
then **Domain join instead**. That makes a local account, not a Microsoft one. Name it
`<local-admin>`, with a password used nowhere else. Turn every privacy option off: location, find
my device, diagnostic data, inking and typing, tailored experiences, advertising. Diagnostic
data may only go down to required. These settings decide what Windows sends to Microsoft,
not what it logs, so they change nothing the sensors read.

Setup's screen labels change between builds; the ones here are from this build.

Setup may download and install updates before the first sign-in. The way out is still open,
so let it.

At the desktop, take the ISO out and reach the VM from **[WIN]**:

```powershell
Set-VMDvdDrive ws01 -Path $null
$w = Get-Credential <local-admin>
```

The prompt takes the next pasted line as input, so the credential gets its own block. Then:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  hostname
  Get-NetIPAddress -AddressFamily IPv4 |
    ft InterfaceAlias, IPAddress
}
```

Want: a generated name and `<ws-ip>` on `Ethernet`.

## 5. Name it — [WIN]

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  Set-TimeZone -Id 'US Mountain Standard Time'
  $t = Test-NetConnection www.microsoft.com -Port 443
  "internet: $($t.TcpTestSucceeded)"
  Rename-Computer WS01 -Restart
}
```

About a minute after it restarts:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  hostname
  (Get-NetRoute 0.0.0.0/0).NextHop
  (Get-DnsClientServerAddress Ethernet -AddressFamily IPv4).ServerAddresses
  $sl = "$env:windir\System32\slmgr.vbs"
  cscript //nologo $sl /xpr
  cscript //nologo $sl /dlv | Select-String 'Name', 'Status'
}
```

Want: `WS01`, `<range-gw>`, `<public-dns>`, and `Licensed` with an end date 90 days out.
`Get-NetIPConfiguration` through `Invoke-Command` prints the gateway and resolvers as object
names, not addresses, so the block reads them directly.

## 6. Patch once, freeze — [WS], [WIN]

Patch at the screen: **Settings**, **Windows Update**, **Check for updates**, restart, and
repeat until nothing is offered. Skip any feature update. Then record and freeze, from
**[WIN]**:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  Get-ItemProperty $k |
    fl CurrentBuild, UBR, DisplayVersion
  Get-HotFix | sort InstalledOn |
    ft HotFixID, Description, InstalledOn
  $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows' +
    '\WindowsUpdate\AU'
  New-Item $au -Force | Out-Null
  Set-ItemProperty $au NoAutoUpdate 1 -Type DWord
  "NoAutoUpdate: $((Get-ItemProperty $au).NoAutoUpdate)"
}
```

The build and the updates go in `images.json`. As on the servers, `NoAutoUpdate` is a default
changed on purpose and goes in the weakness manifest: every attack run meets the same build.

## 7. Stage its files, then close the way out — [WIN]

### 7a. Stage — [WIN]

The workstation needs the same three files as the servers: the Wazuh agent at the manager's
version, `4.14.11`, Sysmon 15.30 and the pinned sysmon-modular config. They are copied from
`SRV01` through the host, not downloaded again. The agent at 4.14.11 is on `SRV01` only after
[runbook 07](07-member-server-sensors.md) section 1b; run that first. Sysinternals ships Sysmon under an address with
no version in it, so a fresh download can be a different build. Copying keeps one set of bytes
on the range. `SRV01` must be running.

```powershell
$i = 'C:\lab\install'
$z = 'C:\lab\ws01'
New-Item -ItemType Directory $z -Force | Out-Null
$s = New-PSSession -VMName srv01 -Credential $c
$d = New-PSSession -VMName ws01 -Credential $w
Invoke-Command $d {
  New-Item -ItemType Directory C:\lab\install -Force | Out-Null
}
foreach ($n in 'wazuh-agent-4.14.11-1.msi',
  'Sysmon.zip', 'sysmonconfig.xml') {
  Copy-Item "$i\$n" "$z\$n" -FromSession $s
  Copy-Item "$z\$n" "$i\$n" -ToSession $d
}
Invoke-Command $d {
  cd C:\lab\install
  Get-ChildItem -File | Get-FileHash | fl Hash, Path
  Expand-Archive Sysmon.zip Sysmon
  (Get-Item Sysmon\Sysmon64.exe).VersionInfo.FileVersion
}
Remove-PSSession $s, $d
Remove-Item $z -Recurse
```

Want: the agent at `6927D6579A87C8AD2DE09DEC99BFBFB233271260BC670FBA6199555313EBBB4B`,
`Sysmon.zip` at `87B176C29E4BE8A943136D5EEC5FF1A2BC0089778722597B6D67CAF1317DD2E1`, the
config at `4516404FA30EE87CEA558567820CDC78863CC4AB07889519E49EAC3CCA92E0D2`, and `15.30`.
The host's staging folder is removed at the end. The host is a monitored endpoint with its
own `C:\lab\install`, so nothing for the range is left beside it.

### 7b. Close it — [WIN]

```powershell
$a = @{ VMName = 'ws01'; Direction = 'Outbound' }
$f = 'Add-VMNetworkAdapterExtendedAcl'
& $f @a -Action Allow -RemoteIPAddress <range-subnet> -Weight 40
& $f @a -Action Deny -RemoteIPAddress 0.0.0.0/0 -Weight 10
& $f @a -Action Deny -RemoteIPAddress "::/0" -Weight 9
Get-VMNetworkAdapterExtendedAcl ws01 |
  ft Action, RemoteIPAddress, RemotePort, Weight
```

Want: six rules. Run twice, the `Add` lines fail with `0x800700B7` ("Cannot create a
file when that file already exists"). Hyper-V refuses a duplicate rule, so the list stays at
six and nothing needs undoing.

## 8. The fence, from its own side — [WIN], [KALI]

With the DC running:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  foreach ($x in '1.1.1.1:443', '<router-ip>:443',
    '<soc-ip>:1514', '<soc-ip>:1515',
    '<soc-ip>:22', '<dc-ip>:389') {
    $h, $p = $x.Split(':')
    $t = Test-NetConnection $h -Port $p -WarningAction 0
    "${x} $($t.TcpTestSucceeded)"
  }
}
```

Want: `True` for the SOC host's 1514 and 1515 and the DC's 389, `False` for the rest.

From **[KALI]**:

```bash
nmap -Pn -p 135,445,3389,5985 <ws-ip>
```

Recorded as they read.

## 9. Join the domain — [WIN]

First check the staged files once more, and point DNS at the DC:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  cd C:\lab\install
  Get-ChildItem -File | Get-FileHash | fl Hash, Path
  Set-DnsClientServerAddress Ethernet -ServerAddresses <dc-ip>
  Resolve-DnsName _ldap._tcp.dc._msdcs.<domain> `
    -Type SRV | ft Name, NameTarget, Port
}
```

Want: the three hashes of section 7a, and the DC on port 389. Then join it. The domain
Administrator's credential is handed in from the host, so its password is never typed at the
workstation. Typing it there is the habit the attack chain feeds on.

```powershell
Invoke-Command -VMName ws01 -Credential $w -Args $c {
  param($c)
  Add-Computer <domain> -Credential $c -Restart
}
```

A minute after the restart, the local account needs the machine's name in front of it:

```powershell
$w = Get-Credential ws01\<local-admin>
```

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  (Get-CimInstance Win32_ComputerSystem).Domain
  "secure channel: $(Test-ComputerSecureChannel)"
  nltest /dsgetdc:<domain>
  w32tm /query /source
}
Invoke-Command -VMName dc01 -Credential $c {
  (Get-ADDomain).DNSRoot
}
```

Want: the domain, `True`, `DC01` named as found, a time source recorded, and the domain name
again from the DC.

Read the protections Windows chose, and change nothing:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  $d = @{ ClassName = 'Win32_DeviceGuard'
    Namespace = 'root\Microsoft\Windows\DeviceGuard' }
  Get-CimInstance @d |
    fl Virtual*Status, SecurityServicesRunning
  Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa |
    fl RunAsPPL
  Get-MpComputerStatus |
    fl RealTimeProtectionEnabled, IsTamperProtected
  manage-bde -status C:
}
```

A `1` in `SecurityServicesRunning` is Credential Guard. `RunAsPPL` is LSA protection: `1`
is on and locked in firmware, `2` is on without the lock, and an empty value means nothing is
written there. These are the defaults every later change is measured against.

## 10. An ordinary user signs in — [WIN], [WS]

The account is made on the DC. The password is read on the host and handed in, so it never
shows on a screen:

```powershell
$pw = Read-Host 'New password' -AsSecureString
```

```powershell
Invoke-Command -VMName dc01 -Credential $c -Args $pw {
  param($pw)
  $u = @{ Name = '<user>'; SamAccountName = '<user>'
    UserPrincipalName = '<user>@<domain>'
    AccountPassword = $pw; Enabled = $true }
  New-ADUser @u
  (Get-ADPrincipalGroupMembership <user>).Name
}
```

Want: `Domain Users` and nothing else. Paste the whole block. Its inside has to run on the
DC; run on the host, `New-ADUser` is not a known command.

The domain's default policy wants at least seven characters, three of the four kinds
(upper case, lower case, digit, symbol), and not the account name. **A refused password does
not mean no account.** `New-ADUser` can create the account and then fail on the password,
which leaves it disabled with no password set. It can be marked as not needing one, a
weakness nobody chose. If the password is refused, set a new `$pw` and finish the account
instead of creating it again:

```powershell
Invoke-Command -VMName dc01 -Credential $c -Args $pw {
  param($pw)
  $ErrorActionPreference = 'Stop'
  Set-ADAccountPassword <user> -Reset -NewPassword $pw
  Set-ADUser <user> -PasswordNotRequired $false
  Enable-ADAccount <user>
  Get-ADUser <user> -Properties PasswordNotRequired,
    PasswordLastSet |
    fl Name, Enabled, PasswordNotRequired, PasswordLastSet
  (Get-ADPrincipalGroupMembership <user>).Name
}
```

Want: `Enabled` `True`, `PasswordNotRequired` `False`, a `PasswordLastSet` from just now, and
`Domain Users` only.

On **[WS]**, at the screen. In the console window, open **View** and clear **Enhanced
Session** first. An enhanced session is a remote desktop connection underneath, so it logs as
a remote sign-in, and an ordinary user may be refused. Sign out of `<local-admin>` or pick
**Other user**, and sign in as `<netbios-name>\<user>`. The first sign-in builds a profile and
takes a minute or two. Then, on **[WIN]**:

```powershell
Invoke-Command -VMName ws01 -Credential $w {
  $q = @{ LogName = 'Security'; Id = 4624 }
  Get-WinEvent -FilterHashtable $q -MaxEvents 300 |
    ? { $_.Properties[5].Value -eq '<user>' } |
    ft TimeCreated, @{ n = 'Type'
      e = { $_.Properties[8].Value } }
}
```

Want: a row with type `2`, a sign-in at the keyboard. Type `10` means the enhanced session was
still on.

## 11. Sensors — [WIN], [WS]

`WS01` gets Sysmon and the Wazuh agent in [runbook 07](07-member-server-sensors.md)
section 9, after its server-side steps. The files are the ones section 7a staged, so runbook
07's installer swap does not apply. Sysmon goes in **before** the agent, so the agent's
install command line is recorded by a live sensor.

## 12. What it showed here

Run 2026-12-20, by hand, one section at a time.

Sections 1 to 3:

- **The read-back matched every value wanted:** `Off`, generation 2, `4294967296` bytes with
  dynamic memory `False`, 2 processors, automatic checkpoints `False`, start `Nothing`, stop
  `ShutDown`, Secure Boot `On`, TPM `True`, one disk, the ISO, one adapter on `range` and the
  three rules.

Sections 4 to 6:

- **Setup stopped at the network page** and took its address from the short `netsh` lines.
- **It installed updates before the first sign-in.** The way out was still open, so this counts
  as part of the one patch pass.
- **Licensed for 90 days,** to 2027-03-20.
- **Build `26100.10253` (24H2)** after one patch pass. Updates: `KB5043113` (in the install
  media), `KB5135565`, `KB5124007`, `KB5143899`, `KB5137282`, `KB5050575` and `KB5135000`.
  The build and the list are in the image pin file.
- **The freeze reads back:** `NoAutoUpdate` is `1`, listed in the weakness manifest beside
  the servers' entries.
- **`Get-NetIPConfiguration` through `Invoke-Command`** printed the gateway and resolvers as
  object names. `Get-NetRoute` read the gateway as `<range-gw>`.

Sections 7 and 8:

- **The three files came from `SRV01`,** so the range runs one set of bytes. All three hashes
  equal their pins, and Sysmon reads `15.30`.
- **The way out is closed:** five rules. From the workstation, the SOC host's 1514 and 1515
  and the DC's 389 read `True`. The internet, the router and the SOC host's 22 read `False`.
- **The close ran twice by mistake.** The second run's `Add` lines failed with `0x800700B7`,
  and the list stayed at five rules.
- **From Kali only 135 is open;** 445, 3389 and 5985 read `filtered`. The workstation's own
  firewall keeps SMB closed to the range.

Section 9:

- **Joined.** The domain as chosen, `Test-ComputerSecureChannel` `True`, and `nltest` found
  `DC01` as PDC, KDC and time server in the same site. `Get-ADDomain` on the DC returned the
  same name, and the workstation's lookup of the domain's LDAP record answered with `DC01` on
  389.
- **The time source is `VM IC Time Synchronization Provider`,** as on `SRV01`. The Hyper-V
  host's clock wins over the domain's own. Recorded, not changed.
- **Credential Guard is not running.** Virtualization-based security reads `0` and
  `SecurityServicesRunning` reads `0`.
- **LSA protection is on:** `RunAsPPL` reads `2`, on without the firmware lock. Nothing in
  this runbook set it. A credential dump on this machine meets it first.
- **Defender:** real-time protection and tamper protection are both on.
- **The disk is encrypted with no key protector,** so BitLocker reports protection `Off`.
  Windows encrypted it by itself. Nothing was set.

Section 10:

- **The first password was refused by the domain's policy,** and the account was created
  anyway. A second `New-ADUser` answered "The specified account already exists". The account
  was finished with `Set-ADAccountPassword -Reset`, `Set-ADUser -PasswordNotRequired $false`
  and `Enable-ADAccount`, and read back `Enabled` `True`, `PasswordNotRequired` `False`,
  `Domain Users` only.
- **The first try ran the inside of the block on the host,** where `New-ADUser` is not a known
  command. Nothing was created by it.
- **The sign-in logged as 4624, type 2,** a sign-in at the keyboard.

Section 11:

- **Sysmon went in before the agent,** and the agent enrolled with the manager. Runbook 07
  records the checks.

[Back to the Phase C runbooks](../README.md)
