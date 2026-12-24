# The member server: a second victim, joined to the domain

> **What this does:** builds the VM for the domain's member server, fences it before it ever
> starts, installs Windows Server without the desktop, patches it once and freezes it,
> closes its way out, and joins it to the domain the DC holds.
>
> **Why it matters for a SOC:** most attacks on a domain start on a member, not on the DC.
> A member server is where stolen credentials get used, where services run under domain
> accounts, and where an attacker moves sideways before reaching the DC. Its logs are the
> second half of the story the DC's logs tell.
>
> Steps are tagged **[WIN]** (the Hyper-V host), **[SRV]** (inside the VM), **[DC]** and
> **[KALI]**. Real names and addresses are placeholders: `<range-gw>`, `<srv-ip>`,
> `<dc-ip>`, `<soc-ip>`, `<lan-subnet>`, `<range-subnet>`, `<server-iso>`, `<public-dns>`,
> `<host-lan-ip>`, `<router-ip>`, `<lan-device-ip>`, `<host-range-ipv6>`, `<if-index>`,
> `<domain>`, `<domain-label>` (its first label) and `<netbios-name>`.
>
> **Run in full 2026-12-08 to 2026-12-10, by hand, one section at a time.** It follows
> runbook 03's pattern and differs where a member server without the desktop differs from a
> DC with it. Section 10 records what each step showed.

---

## 0. The order, and why it is this order

| Step | Why here |
|---|---|
| 1. Create the VM | nothing runs yet |
| 2. Fence it | the per-VM rules go on before the first start |
| 3. Read it back | the result is checked, not the clicks |
| 4. Install Windows Server | from the same pinned ISO as the DC, without the desktop |
| 5. Name it and give it an address | before the join writes both into the domain |
| 6. Activate, patch once, freeze | both need the way out, which is still open |
| 7. Fetch what it needs, close the way out | before the join, and never reopened |
| 8. The fence, from its own side | rules are per adapter, so each VM's are proven on it |
| 9. Join the domain | needs only the DC, which sits inside the range |

How this differs from the DC:

- **No desktop.** It runs Server Core: no Start menu, no Explorer, no Server Manager
  window. It is administered from a command line and by remote tools. It uses less memory
  and disk, and it has less code to patch and attack. Most real member servers run this
  way.
- **No promotion.** It joins the domain as an ordinary member. It holds no copy of the
  directory.
- **The join comes last.** The DC is inside the range, so the join needs no way out.

## 1. Create the VM — [WIN]

| Choice | Value | Hyper-V Manager | PowerShell |
|---|---|---|---|
| Name and folder | `srv01`, `C:\range\vm` | **Specify Name and Location** | `-Name`, `-Path` |
| Generation | 2 | **Specify Generation** | `-Generation` |
| Memory | 2,560 MB fixed | **Assign Memory** | `-MemoryStartupBytes`, `Set-VMMemory` |
| Switch | `range` | **Configure Networking** | `-SwitchName` |
| Disk | new, 40 GB | **Connect Virtual Hard Disk** | `-NewVHDPath`, `-NewVHDSizeBytes` |
| Install media | the Server ISO | **Installation Options** | `Add-VMDvdDrive`, `Set-VMFirmware` |

Secure Boot stays on, as on the DC.

### 1a. In Hyper-V Manager

Select the host, then **Actions**, **New**, **Virtual Machine**.

1. **Specify Name and Location.** Name: `srv01`. Tick **Store the virtual machine in a
   different location**, `C:\range\vm`.
2. **Specify Generation.** Generation 2.
3. **Assign Memory.** `2560` MB, dynamic memory off.
4. **Configure Networking.** `range`.
5. **Connect Virtual Hard Disk.** **Create a virtual hard disk**, name `srv01.vhdx`, size
   `40` GB, in the location the wizard offers.
6. **Installation Options.** **Install an operating system from a bootable image file**,
   the Server ISO in `C:\range\iso`.
7. **Summary**, then **Finish**. Do not start it.

Then **Settings**: **Processor** `2`; **Checkpoints**, clear **Use automatic checkpoints**;
**Automatic Start Action** **Nothing**; **Automatic Stop Action** **Shut down the guest
operating system**.

### 1b. In PowerShell

```powershell
New-Item -ItemType Directory -Path C:\range\vm\srv01
$vm = @{
  Name = "srv01"
  Generation = 2
  MemoryStartupBytes = 2560MB
  NewVHDPath = "C:\range\vm\srv01\srv01.vhdx"
  NewVHDSizeBytes = 40GB
  SwitchName = "range"
  Path = "C:\range\vm"
}
New-VM @vm
Set-VMProcessor -VMName srv01 -Count 2
Set-VMMemory -VMName srv01 -DynamicMemoryEnabled $false
$s = @{
  Name = "srv01"
  AutomaticCheckpointsEnabled = $false
  AutomaticStartAction = "Nothing"
  AutomaticStopAction = "ShutDown"
}
Set-VM @s
Add-VMDvdDrive -VMName srv01 -Path C:\range\iso\<server-iso>
Set-VMFirmware -VMName srv01 -FirstBootDevice (Get-VMDvdDrive -VMName srv01)
```

## 2. Fence it before its first start — [WIN]

The same three rules the DC started with.

```powershell
$vm = "srv01"
$a = @{ VMName = $vm; Direction = "Outbound"; Stateful = $true; Protocol = "TCP" }
Add-VMNetworkAdapterExtendedAcl @a -Action Allow -RemoteIPAddress <soc-ip> -RemotePort 1514 -Weight 100
Add-VMNetworkAdapterExtendedAcl @a -Action Allow -RemoteIPAddress <soc-ip> -RemotePort 1515 -Weight 99
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress <lan-subnet> -Weight 50
```

With these on, it can reach the SOC host's two agent ports, the range, and the internet. It
cannot reach the host's services, the router or anything else on the home LAN.

## 3. Read it back — [WIN]

```powershell
Get-VM srv01 | Format-List Name, State, Generation, MemoryStartup, DynamicMemoryEnabled, ProcessorCount, Path
Get-VM srv01 | Format-List AutomaticCheckpointsEnabled, AutomaticStartAction, AutomaticStopAction
Get-VMFirmware srv01 | Format-List SecureBoot
Get-VMHardDiskDrive -VMName srv01 | Format-Table Path
Get-VMDvdDrive -VMName srv01 | Format-Table Path
Get-VMNetworkAdapter -VMName srv01 | Format-Table VMName, SwitchName
Get-VMNetworkAdapterExtendedAcl -VMName srv01 | Format-Table Action, Direction, RemoteIPAddress, RemotePort, Weight
```

Want: `Off`, generation 2, 2,560 MB (`2684354560` bytes) with dynamic memory `False`, 2
processors, automatic checkpoints `False`, start `Nothing`, stop `ShutDown`, Secure Boot
`On`, one disk under `C:\range\vm\srv01`, the ISO in the DVD drive, one adapter on `range`,
and three rules.

## 4. Install Windows Server — [WIN], [SRV]

```powershell
Start-VM srv01
vmconnect localhost srv01
```

Press a key at **Press any key to boot from CD or DVD**, as on the DC.

In Setup, the same choices as the DC except the image:

- Image: **Windows Server 2025 Standard Evaluation**, the one **without** "(Desktop
  Experience)". The ISO's other three images are the desktop version and the two
  Datacenter ones.
- Disk: the one 40 GB disk, unallocated.

At first start a text screen says the Administrator's password must be changed before
signing in. Choose **OK** and set a password made for this range and used nowhere else.
Then a menu called **SConfig** opens on its own. It is Server Core's setup menu; option
**15** leaves it for a PowerShell prompt, and `sconfig` brings it back.

Take the ISO out, on **[WIN]**:

```powershell
Set-VMDvdDrive -VMName srv01 -Path $null
```

### Running commands on it

Server Core's console has no clipboard sharing. Two ways to get commands in:

- **PowerShell Direct, from [WIN].** It runs commands in the VM over Hyper-V's
  own channel to the guest, not the network, so the fence does not affect it:

  ```powershell
  Enter-PSSession -VMName srv01 -Credential Administrator
  ```

  The prompt then reads `[srv01]: PS ...` and everything typed runs inside the VM. Pastes
  land as they do in any PowerShell window on the host. `Exit-PSSession` leaves. It does
  not survive the VM restarting; enter it again after each restart.
- **The console, typing.** Hyper-V's console window has **Clipboard**, **Type clipboard
  text**, which types the host's clipboard into the VM one key at a time. It works for
  short lines.

On this range PowerShell Direct connected on the first try. If it refuses, the console
works.

## 5. Name it and give it an address — [SRV]

```powershell
Get-NetAdapter | Format-Table Name, Status, MacAddress
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress <srv-ip> -PrefixLength 24 -DefaultGateway <range-gw>
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses <public-dns>
Set-TimeZone -Id "US Mountain Standard Time"
Test-NetConnection www.microsoft.com -Port 443
Rename-Computer -NewName SRV01 -Restart
```

DNS points at a public resolver until the join, which points it at the DC. After the
restart:

```powershell
hostname
Get-NetIPConfiguration
```

Want: `SRV01`, the address, the gateway and the resolver.

## 6. Activate, patch once, freeze — [SRV]

Activation, the same check as the DC:

```powershell
$sl = "$env:windir\System32\slmgr.vbs"
cscript //nologo $sl /xpr
cscript //nologo $sl /dlv
```

`slmgr` on its own answers in a message box, which a PowerShell Direct session never shows.
`cscript` prints the same answer as text.

Patch from the **console**, not PowerShell Direct, since SConfig is a full-screen menu:
`sconfig`, option **6**, **All quality updates**, install, restart, and repeat until
nothing is offered. Then record and freeze:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Format-List CurrentBuild, UBR, DisplayVersion
Get-HotFix | Sort-Object InstalledOn | Format-Table HotFixID, Description, InstalledOn
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $au -Force
Set-ItemProperty -Path $au -Name NoAutoUpdate -Value 1 -Type DWord
```

Its build goes into `images.json` beside the DC's. It may land on a later revision than the
DC's `26100.33822` if Microsoft has shipped since; that is recorded, not corrected. As on the
DC, `NoAutoUpdate` is a default changed on purpose and goes in the weakness manifest.

## 7. Fetch what it needs, then close the way out — [SRV], [WIN]

### 7a. Fetch — [SRV]

The same three files the DC holds:

```powershell
New-Item -ItemType Directory -Path C:\lab\install -Force
cd C:\lab\install
curl.exe -LO https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.9-1.msi
curl.exe -LO https://download.sysinternals.com/files/Sysmon.zip
$g = "https://raw.githubusercontent.com/olafhartong/sysmon-modular"
curl.exe -LO "$g/a9ff298f6d228c181be71b213c73d111c6096f41/sysmonconfig.xml"
Expand-Archive Sysmon.zip -DestinationPath Sysmon
Get-AuthenticodeSignature *.msi, Sysmon\Sysmon64.exe | ft Status, SignerCertificate
(Get-Item Sysmon\Sysmon64.exe).VersionInfo.FileVersion
Get-FileHash *.msi, *.zip, *.xml | ft Hash, Path
```

Want: both signatures `Valid` with Microsoft and Wazuh as signers, and the MSI and config
hashes equal to runbook 03 section 8a's table. If `Sysmon.zip`'s hash differs from the DC's,
Sysinternals has shipped a new Sysmon; the version line says which, and the range then runs
two versions until one is chosen.

### 7b. Close it — [WIN]

```powershell
$vm = "srv01"
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <range-subnet> -Weight 40
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress 0.0.0.0/0 -Weight 10
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress "::/0" -Weight 9
Get-VMNetworkAdapterExtendedAcl -VMName $vm | Format-Table Action, Direction, RemoteIPAddress, RemotePort, Weight
```

On **[SRV]**:

```powershell
Test-NetConnection 1.1.1.1 -Port 443
Test-NetConnection <soc-ip> -Port 1514
Test-NetConnection <dc-ip> -Port 389
```

Want: `False`, `True`, `True`.

## 8. The fence, from its own side — [SRV], [KALI]

The same probe set as runbook 03 section 8c, run on **[SRV]** with the host's range
link-local address read fresh (copied without its `%number`; the zone is the sender's own
interface index, from `Get-NetAdapter`):

```powershell
function T($h, $p) {
  $r = Test-NetConnection $h -Port $p -WarningAction SilentlyContinue
  "{0} {1} {2}" -f $h, $p, $r.TcpTestSucceeded
}
22, 135, 445, 5985 | % { T <range-gw> $_ }
22, 135, 445, 5985 | % { T <host-lan-ip> $_ }
53, 80, 443 | % { T <router-ip> $_ }
22, 445 | % { T <lan-device-ip> $_ }
22, 443, 9200, 55000 | % { T <soc-ip> $_ }
1514, 1515 | % { T <soc-ip> $_ }
T "<host-range-ipv6>%<if-index>" 445
```

Want: `True` on the SOC host's 1514 and 1515 and `False` on every other line.

From **[KALI]**:

```bash
nmap -Pn -p 135,445,3389,5985 <srv-ip>
```

Recorded as they read. A fresh Server Core install was expected to answer on 445 and 5985
(remote PowerShell); section 10 says what it did.

## 9. Join the domain — [SRV], [DC]

The DC must be running. On **[SRV]**:

```powershell
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses <dc-ip>
Resolve-DnsName _ldap._tcp.dc._msdcs.<domain> -Type SRV | ft Name, NameTarget, Port
Add-Computer -DomainName <domain> -Credential <netbios-name>\Administrator -Restart
```

- **DNS goes to the DC first.** A member finds its domain by asking DNS for the domain's
  service record. The second line proves the answer comes back before the join is tried.
- **`Add-Computer`** asks for the domain Administrator's password, creates the computer's
  account in the directory, gives the machine its own secret shared with the domain, and
  restarts.

After the restart, sign in as `<netbios-name>\Administrator` and read back:

```powershell
(Get-CimInstance Win32_ComputerSystem).Domain
Test-ComputerSecureChannel
nltest /dsgetdc:<domain>
w32tm /query /source
certutil -ADCA | findstr /i "cn= dNSHostName"
certutil -config "DC01.<domain>\<domain-label>-DC01-CA" -ping
```

Want: the domain name; `True`; the DC named as found; a time source of either the DC or `VM IC Time Synchronization
Provider` (Hyper-V hands its guests the host clock; which one wins is recorded); and
`certutil -ADCA` naming `<domain-label>-DC01-CA` (found through the directory), and the
`-config` ping reaching it with its interface alive. A bare
`certutil -ping` asks only for a CA on this machine and fails on a member with
`0x80070103` ("No local Certification Authority"); the CA has to be named.

On **[DC]**:

```powershell
Get-ADComputer SRV01 | ft Name, DistinguishedName, Enabled
```

Want: `SRV01`, in the default `Computers` container, enabled. Moving it to its own unit is a
later runbook's choice, made on purpose and recorded.

## 10. What it showed here

Run 2026-12-08 to 2026-12-10, by hand, one section at a time.

Sections 1 to 3:

- **The first `Add-VMDvdDrive` failed with `0x80070003`** (path not found): the USB drive
  that held the install media had died. The Server ISO was downloaded again to
  `C:\range\iso` and matched its pin: same file name, same size, same SHA-256. That folder
  is the media path from now on.
- **The read-back matched every value wanted:** `Off`, generation 2, `2684354560` bytes with
  dynamic memory `False`, 2 processors, automatic checkpoints `False`, start `Nothing`, stop
  `ShutDown`, Secure Boot `On`, one disk, the ISO in the DVD drive, one adapter on `range`
  and the three rules.
- **The first boot entry reads `Drive`,** which names a DVD and a disk alike. Section 4's
  "Press any key to boot from CD or DVD" is the check that it is the DVD.

Section 4:

- **Server 2025 Standard Evaluation, without the desktop, installed from the DVD.**
- **PowerShell Direct connected on the first try,** so it was the way in for every section
  after this one.
- **The ISO was not taken out on this run.** The VM boots from disk unless a key is pressed
  at the DVD prompt, so it does no harm, but the removal line is there to be run.

Section 5:

- **One adapter, `Ethernet`,** with a Hyper-V MAC. The internet test read `True` before the
  rename.
- **After the restart:** `SRV01`, the address, the gateway and the public resolver.
- **One near miss, no harm.** The first adapter check went into the host's PowerShell
  window, not the VM's, and listed the host's adapters. It was caught before any address
  line ran. With the host and a PowerShell Direct session open side by side, read the
  prompt first: `[srv01]: PS` is the VM.

Section 6:

- **The evaluation activated itself:** `ServerStandardEval`, a time-based evaluation,
  `Licensed`, 180 days.
- **One pass of 11 quality updates, then nothing offered.** Feature updates were skipped on
  purpose, quality only, as on the DC. The build moved to `26100.34029` (24H2), a later
  revision than the DC's `26100.33822`. Recorded, not corrected; the build and the update
  list are in the image pin file.
- **The freeze reads back:** `NoAutoUpdate` is `1`, owed to the weakness manifest as on the
  DC.

Sections 7a and 7b:

- **The MSI and the config match the DC's hashes,** and both signatures are `Valid`, signed
  by Wazuh, Inc and Microsoft Windows Publisher.
- **`Sysmon.zip` did not match: it is Sysmon 15.30,** against the DC's 15.22. Sysinternals
  shipped in between, as section 7a allowed for. The range VMs (the DC, this server and the
  workstation) will run 15.30, and the DC's staged 15.22 is swapped when its agent goes in.
  The Phase A endpoint stays on its own version, a separate decision.
- **The way out is closed:** five rules on the adapter. The public test reads `False`, ping
  included; the SOC host's event port `True`; the DC's LDAP port `True`. The DC's port
  first read unreachable because the DC was off. Started, it answered.

Section 8:

- **From the server, every probe read `False` except the SOC host's two agent ports.**
- **The IPv6 probe was first sent with the host's zone number,** the slip runbooks 02 and 03
  recorded. Sent again with the server's own, it read `False`.
- **From Kali only 5985 is open;** 135, 445 and 3389 read `filtered`. Not the 445 and 5985
  the section expected.

Section 9:

- **Joined.** The domain as chosen, `Test-ComputerSecureChannel` `True`, and `nltest` found
  the DC as PDC, KDC and time server in the same site.
- **The time source is `VM IC Time Synchronization Provider`.** The Hyper-V host's clock
  wins over the domain's own on this member. Recorded, not changed.
- **A bare `certutil -ping` failed with `0x80070103`.** It asks only for a CA on the
  machine it runs on. `certutil -ADCA` found the CA through the directory, and the ping by
  name answered: `ICertRequest2 interface is alive`. Section 9 now names the CA.
- **On the DC, `SRV01` sits in the default `Computers` container, enabled.**
- **445 still read `filtered` from Kali after the join.** The server is on the Domain
  profile and `LanmanServer` runs, but every inbound File and Printer Sharing rule, `SMB-In`
  included, is off on every profile. A fresh Server keeps SMB closed at its own firewall
  until it shares something. Opening it is a weakness planted on purpose, so it is written
  with the attack chain and its manifest entry, not here.
