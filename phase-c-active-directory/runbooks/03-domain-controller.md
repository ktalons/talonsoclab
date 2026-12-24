# The domain controller: the range's first victim, from an empty VM to a promoted DC

> **What this does:** builds the VM the domain lives on, fences it before it ever starts,
> installs Windows Server on it, and promotes it to the first domain controller of a new
> forest.
>
> **Why it matters for a SOC:** the domain controller holds every account's secrets and
> signs every Kerberos ticket. Most of what an attacker does in a Windows network is aimed
> at it or passes through it, so most of what a defender needs to see is logged on it. To
> read those logs well, build one.
>
> Steps are tagged **[WIN]** (the Hyper-V host), **[DC]** (inside the VM) and **[KALI]**.
> Real names and addresses are placeholders: `<range-gw>`, `<dc-ip>`, `<soc-ip>`,
> `<lan-subnet>`, `<server-iso>` and `<domain>`.
>
> **Run in full on 2026-12-06, by hand, one section at a time;** section 9 says what each
> showed. The Setup screen labels in section 4 are written from memory.

---

## 0. The order, and why it is this order

| Step | Why here |
|---|---|
| 1. Create the VM | nothing runs yet |
| 2. Fence it | the per-VM rules go on before the first start, so it never has a second unfenced |
| 3. Read it back | the result is checked, not the clicks |
| 4. Install Windows Server | from the pinned ISO |
| 5. Name it and give it an address | a DC's name and address should never change after promotion |
| 6. Activate, and settle its update level | both need the way out, which is still open |
| 7. Promote it | the forest and domain are created here |
| 8. Close the way out | before anything weak is planted, and never reopened |

## 1. Create the VM — [WIN]

Two ways to the same VM. Do one, then run the read-back in section 3.

| Choice | Value | Hyper-V Manager | PowerShell |
|---|---|---|---|
| Name and folder | `dc01`, `C:\range\vm` | **Specify Name and Location** | `-Name`, `-Path` |
| Generation | 2 | **Specify Generation** | `-Generation` |
| Memory | 4,096 MB fixed | **Assign Memory** | `-MemoryStartupBytes`, `Set-VMMemory` |
| Switch | `range` | **Configure Networking** | `-SwitchName` |
| Disk | new, 60 GB | **Connect Virtual Hard Disk** | `-NewVHDPath`, `-NewVHDSizeBytes` |
| Install media | the Server ISO | **Installation Options** | `Add-VMDvdDrive`, `Set-VMFirmware` |

Two things differ from the attacker VM:

- **The disk is new and empty.** A new virtual disk is dynamic: the file starts small and
  grows as the guest writes, up to its 60 GB limit. The host gives up only the space in use.
- **Secure Boot stays on.** Hyper-V's default template trusts Microsoft's Windows boot
  loader, which is what this VM boots. It was turned off for Kali because Kali's loader is
  not signed by that key.

### 1a. In Hyper-V Manager

Select the host, then **Actions**, **New**, **Virtual Machine**.

1. **Specify Name and Location.** Name: `dc01`. Tick **Store the virtual machine in a
   different location**, `C:\range\vm`.
2. **Specify Generation.** Generation 2.
3. **Assign Memory.** `4096` MB, dynamic memory off.
4. **Configure Networking.** `range`.
5. **Connect Virtual Hard Disk.** **Create a virtual hard disk**, name `dc01.vhdx`, size
   `60` GB. Leave the location the wizard offers, which is under the VM's own folder.
6. **Installation Options.** **Install an operating system from a bootable image file**,
   and browse to the Server ISO in `D:\range\iso`.
7. **Summary**, then **Finish**. Do not start it.

Then **Settings**: **Processor** `2`; **Checkpoints**, clear **Use automatic checkpoints**;
**Automatic Start Action** **Nothing**; **Automatic Stop Action** **Shut down the guest
operating system**. The stop action can only be set while the VM is off, which it is.

### 1b. In PowerShell

```powershell
New-Item -ItemType Directory -Path C:\range\vm\dc01
New-VM -Name dc01 -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath C:\range\vm\dc01\dc01.vhdx -NewVHDSizeBytes 60GB -SwitchName range -Path C:\range\vm
Set-VMProcessor -VMName dc01 -Count 2
Set-VMMemory -VMName dc01 -DynamicMemoryEnabled $false
Set-VM -Name dc01 -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
Add-VMDvdDrive -VMName dc01 -Path D:\range\iso\<server-iso>
Set-VMFirmware -VMName dc01 -FirstBootDevice (Get-VMDvdDrive -VMName dc01)
```

The last two lines are the wizard's **Installation Options** page: a virtual DVD drive
holding the ISO, and the firmware told to try it first.

The ISO sits on a volume with no file permissions. If Hyper-V refuses to attach or boot it
from there, copy it to `C:\range\iso` and point the drive at the copy.

## 2. Fence it before its first start — [WIN]

The rule set proven on the attacker VM in runbook 01, section 6. Port rules are part of the
VM's configuration, so they go on while it is off.

```powershell
$vm = "dc01"
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <soc-ip> -RemotePort 1514 -Protocol TCP -Weight 100 -Stateful $true
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <soc-ip> -RemotePort 1515 -Protocol TCP -Weight 99 -Stateful $true
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress <lan-subnet> -Weight 50
```

With these on, the DC can reach the SOC host's two agent ports, the range, and the
internet. It cannot reach the host's services, the router or anything else on the home LAN.
The internet stays reachable until section 8.

## 3. Read it back — [WIN]

```powershell
Get-VM dc01 | Format-List Name, State, Generation, MemoryStartup, DynamicMemoryEnabled, ProcessorCount, Path
Get-VM dc01 | Format-List AutomaticCheckpointsEnabled, AutomaticStartAction, AutomaticStopAction
Get-VMFirmware dc01 | Format-List SecureBoot
Get-VMHardDiskDrive -VMName dc01 | Format-Table Path
Get-VMDvdDrive -VMName dc01 | Format-Table Path
Get-VMNetworkAdapter -VMName dc01 | Format-Table VMName, SwitchName
Get-VMNetworkAdapterExtendedAcl -VMName dc01 | Format-Table Action, Direction, RemoteIPAddress, RemotePort, Weight
```

Want: `Off`, generation 2, 4 GB with dynamic memory `False`, 2 processors, automatic
checkpoints `False`, start `Nothing`, stop `ShutDown`, Secure Boot `On`, one disk under
`C:\range\vm\dc01`, the ISO in the DVD drive, one adapter on `range`, and three rules.

## 4. Install Windows Server — [WIN], [DC]

```powershell
Start-VM dc01
vmconnect localhost dc01
```

The firmware shows **Press any key to boot from CD or DVD** for a few seconds. Click into
the window and press a key. If it is missed, the VM finds no system on the empty disk; use
**Action**, **Reset** and try again.

In Setup:

1. Language and keyboard: leave the defaults.
2. Choose to **install** Windows Server, not to repair.
3. Image: **Windows Server 2025 Standard Evaluation (Desktop Experience)**. The ISO holds
   four images: Standard and Datacenter, each with and without the desktop. An evaluation
   ISO asks for no product key.
4. Accept the licence terms.
5. Disk: the one 60 GB disk, unallocated. Select it and continue. Setup makes the
   partitions itself.

It copies files and restarts on its own, about ten to twenty minutes. Do not press a key at
the DVD prompt on those restarts, or Setup starts over.

At first start it asks for the built-in **Administrator** account's password. Use a
password made for this range and used nowhere else. Then sign in.

The Setup screens above are written from memory of Server 2025's installer. If a label
reads differently, the choice it stands for is the same.

Take the ISO out, so a later restart cannot boot it:

```powershell
Set-VMDvdDrive -VMName dc01 -Path $null
```

## 5. Name it and give it an address — [DC]

Both are done before promotion. A domain controller's name and address are written into
DNS records and into every member that joins; changing either afterwards is a repair job.

In an administrator PowerShell on the DC:

```powershell
Get-NetAdapter | Format-Table Name, Status, MacAddress
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress <dc-ip> -PrefixLength 24 -DefaultGateway <range-gw>
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses <public-dns>
Set-TimeZone -Id "US Mountain Standard Time"
Test-NetConnection www.microsoft.com -Port 443
Rename-Computer -NewName DC01 -Restart
```

- **The first line** prints the adapter's real name. Use it if it is not `Ethernet`.
- **DNS points at a public resolver for now.** After promotion the DC is the domain's DNS
  server and points at itself.
- **`Test-NetConnection`** proves the way out works before the name change restarts the VM.
  Want: `TcpTestSucceeded : True`.
- **`Rename-Computer`** replaces the random name Setup gave it. The restart applies it.

After the restart:

```powershell
hostname
Get-NetIPConfiguration
```

Want: `DC01`, the address, the gateway and the resolver.

## 6. Activate, and settle its update level — [DC]

Both need the way out, which is why it is still open.

### 6a. Activation

An evaluation activates itself once it can reach Microsoft. Check it:

```powershell
slmgr /xpr
slmgr /dlv
```

Want: the first says the evaluation's end date, and the second shows a licence status of
`Licensed` with the time remaining. If it is not yet activated, give it a few minutes
online and check again. An evaluation that is not activated within its first 10 days shuts
itself down.

### 6b. Patch once, then freeze

The install media is a snapshot. Microsoft changes Windows defaults through monthly updates,
Kerberos encryption among them, so a domain built from the media alone would behave like
the month the media was cut and not like a domain a defender runs today. This range patches
each Windows VM once, records exactly where that left it, and then stops.

Patch, either way:

- **Settings**, **Windows Update**, **Check for updates**. Install everything offered,
  restart, and check again until nothing is offered.
- Or `sconfig`, option **6**, then **All quality updates**.

Record where it landed:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Format-List CurrentBuild, UBR, DisplayVersion
Get-HotFix | Sort-Object InstalledOn | Format-Table HotFixID, Description, InstalledOn
```

`CurrentBuild` and `UBR` together are the installed build, for example `26100.` followed by
the update revision. They go into the image pin beside the ISO's hash.

Freeze it:

```powershell
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Force
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name NoAutoUpdate -Value 1 -Type DWord
```

Turning automatic updates off is a Windows default changed on purpose, so it is listed in
the range's weakness manifest with the default it replaced. Once the way out closes in
section 8 no update could arrive anyway; the setting stops the VM from trying and logging
the failures.

## 7. Promote it — [DC]

Promotion turns a standalone server into a domain controller. It installs the directory
database, creates the forest and its first domain, makes this machine the domain's DNS
server, and restarts. A forest is the outer boundary: one schema, one set of enterprise
administrators. A domain is a partition inside it with its own accounts and policies. A
range this size has one of each.

### 7a. Add the role

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
```

This copies the directory service's files and the management tools from the install's own
component store. It needs no way out and changes nothing about the machine yet. Want:
`Success` `True`.

### 7b. Test the promotion before running it

```powershell
$f = @{
  DomainName = "<domain>"
  DomainNetbiosName = "<netbios-name>"
  InstallDns = $true
}
Test-ADDSForestInstallation @f
```

It asks for a **SafeModeAdministratorPassword** and changes nothing. That password is for
Directory Services Restore Mode, the offline boot used to repair or restore the directory
database. It is its own secret, separate from the Administrator's, and it is a credential
an attacker goes after: make one for this range and record it where the range's other
secrets are kept.

Want: `Status` `Success`. Two warnings are expected on a new forest and are not faults: one
about cryptography settings and older clients, and one saying a DNS delegation cannot be
created because no parent zone exists. Nothing above this domain's name holds a zone, so
there is nowhere to put one.

No functional level is named. The forest and the domain take whatever this version of
Windows Server defaults to, and section 7d reads back what that was. The range starts from
defaults and records every change it makes to them.

### 7c. Promote

```powershell
Install-ADDSForest @f
```

Give it the same restore-mode password and confirm. It runs for a few minutes and restarts
by itself.

Three things change at that restart:

- **The local Administrator becomes the domain's Administrator,** with the same password.
  Sign in as `<netbios-name>\Administrator`.
- **The DC points at itself for DNS.** Active Directory is found through DNS: a client asks
  for a service record and gets back the name of a DC. The server that holds those records
  is this one.
- **The resolver it used before becomes a forwarder,** the place this DNS server sends
  questions it cannot answer itself. Once the way out is closed nothing answers there.

### 7d. Read it back

```powershell
Get-ADDomain | fl DNSRoot, NetBIOSName, DomainMode, PDCEmulator
Get-ADForest | fl Name, ForestMode, SchemaMaster
Get-Service NTDS, DNS, Kdc, Netlogon | ft Name, Status
Get-DnsClientServerAddress -AddressFamily IPv4 | ft InterfaceAlias, ServerAddresses
Resolve-DnsName _ldap._tcp.dc._msdcs.<domain> -Type SRV | ft Name, NameTarget, Port
Get-SmbShare | ft Name, Path
Get-DnsServerForwarder
dcdiag /q
```

Want: the domain and NetBIOS names as chosen; this machine as the PDC emulator and schema
master; the four services `Running`; the DNS client pointing at the loopback address; the
service record naming this DC on port 389; the `SYSVOL` and `NETLOGON` shares present; and
the old resolver listed as the forwarder. `dcdiag /q` prints only what fails. Some event
log complaints from the first minutes after promotion are usual and are read before they
are waved through.

## 8. Close the way out — [WIN], [DC], [KALI]

Once closed, the way out is never opened again. So anything the DC still needs from the
internet is fetched first, checked, and left on its disk for a later runbook to install.

### 8a. Fetch what the DC still needs — [DC]

Three files: the SOC agent's installer at the manager's own version, Sysmon, and the same
pinned Sysmon config the Phase A endpoint runs.

```powershell
New-Item -ItemType Directory -Path C:\lab\install -Force
cd C:\lab\install
curl.exe -LO https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.9-1.msi
curl.exe -LO https://download.sysinternals.com/files/Sysmon.zip
$g = "https://raw.githubusercontent.com/olafhartong/sysmon-modular"
curl.exe -LO "$g/a9ff298f6d228c181be71b213c73d111c6096f41/sysmonconfig.xml"
Expand-Archive Sysmon.zip -DestinationPath Sysmon
```

The config is fetched by commit, not from the branch. The project has since removed the
prebuilt file from its main branch; a commit address keeps serving the same bytes.

Check them:

```powershell
Get-AuthenticodeSignature *.msi, Sysmon\Sysmon64.exe | ft Status, Path
(Get-Item Sysmon\Sysmon64.exe).VersionInfo.FileVersion
Get-FileHash *.msi, *.zip, *.xml | ft Hash, Path
```

Want: both signatures `Valid`, a Sysmon version of 15.0 or later, and these hashes:

| File | SHA-256 |
|---|---|
| `wazuh-agent-4.14.9-1.msi` | `E3F18109D36C98C2F861F210FC6661226D99251B79321C5D7FF27821B906EA49` |
| `Sysmon.zip` (fetched 2026-12-06) | `00ECF1B46AEC99299D3AE0BCA79DC621458BD014B20B509D7C5C8E8C8611AA54` |
| `sysmonconfig.xml` | `4516404FA30EE87CEA558567820CDC78863CC4AB07889519E49EAC3CCA92E0D2` |

A signature says who made the file. A hash says it is the same file someone else got. The
two installers are checked both ways; the config is unsigned, so its hash is the gate.
`Sysmon.zip` has no version in its address and changes when a new Sysmon ships, so its
hash is good only for the day it was read.

### 8b. Close it — [WIN]

```powershell
$vm = "dc01"
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <range-subnet> -Weight 40
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress 0.0.0.0/0 -Weight 10
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress "::/0" -Weight 9
Get-VMNetworkAdapterExtendedAcl -VMName $vm | Format-Table Action, Direction, RemoteIPAddress, RemotePort, Weight
```

Want: six rules. Heaviest first, a packet leaving the DC is now allowed to the SOC host's
two agent ports, refused to the rest of the home LAN, allowed to the range, and refused to
everything else, over IPv4 and then over IPv6.

Prove it at once, on **[DC]**:

```powershell
Test-NetConnection 1.1.1.1 -Port 443
Test-NetConnection <soc-ip> -Port 1514
```

Want: `False`, then `True`. The same public test read `True` in section 5, so this test
has been seen to pass and to fail.

After this the DC's forwarder answers nothing. A name outside the domain now takes a few
seconds to fail where it used to resolve.

### 8c. The fence, from the DC's side — [WIN], [DC], [KALI]

The attacker VM's probes proved the fence for one adapter. Rules are per adapter, so the
DC's are proven on the DC.

The host's link-local address on the range adapter, on **[WIN]**:

```powershell
Get-NetIPAddress -InterfaceAlias "vEthernet (range)" -AddressFamily IPv6 | Format-Table IPAddress
```

On **[DC]**:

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

Each refused probe waits about twenty seconds, so the set takes several minutes. Want:
`True` on the SOC host's 1514 and 1515 and `False` on every other line.

From **[KALI]**, the ports a domain member and an attacker both need on a DC:

```bash
nmap -Pn -p 53,88,135,389,445,636,3268 <dc-ip>
```

Want: 88 (Kerberos), 389 (LDAP) and 445 (SMB) `open`. The others are recorded as they
read. The fence stops the range reaching out; inside the range, the attacker must be able
to reach its target.

## 9. What it showed here

Sections 1 to 3, read back before the first start:

- **The VM matched the table on every line:** `Off`, generation 2, 4 GB with dynamic
  memory `False`, 2 processors, automatic checkpoints `False`, start `Nothing`, stop
  `ShutDown`, Secure Boot `On`, one disk under the VM's own folder, one adapter on `range`.
- **The stop action took on the first try.** It was set while the VM had never run, which
  is the state the attacker VM's runbook found it needs.
- **The three port rules were accepted on a VM that has never started** and read back as
  written: the two allows to the SOC host's agent ports at weights 100 and 99, the deny for
  the home LAN at weight 50 with port `ANY`.
- **Hyper-V attached the ISO from the volume with no file permissions.** Attaching is not
  booting; section 4 shows whether it boots from there.

Section 4, the install:

- **The VM booted the ISO from the volume with no file permissions.** No copy to the system
  disk was needed.
- **The guest reports itself as** `Microsoft Windows Server 2025 Standard Evaluation`,
  version `10.0.26100`.
- **The DVD drive reads empty** after the ISO was taken out, so a restart boots the disk.

Section 5, name and address:

- **The adapter was named `Ethernet`,** so the lines ran as written.
- **The way out works from the DC's own address.** `Test-NetConnection` to a public site on
  443 read `TcpTestSucceeded : True` with the DC's address as the source, so the three port
  rules leave the internet reachable, as they did for the attacker VM.
- **After the restart it reads `DC01`** with its address, the range gateway and the public
  resolver, and no IPv6 default gateway.

Section 6, activation and the update level:

- **The evaluation activated itself once the VM was online:** licence status `Licensed`,
  180 days remaining, and an end date 180 days after the install.
- **Patching moved the build from the media's `26100.32230` to `26100.33822`.** Four
  updates are listed as installed. The build and the list are in the image pin file.
- **The freeze reads back:** `NoAutoUpdate` is `1`. It is owed to the weakness manifest as
  its first entry, beside the default it replaced (the policy key absent, automatic updates
  on).

Section 7, the promotion:

- **The forest and the domain exist** under the chosen names, with this machine as PDC
  emulator and schema master.
- **With no level named, both took the newest:** domain mode `Windows2025Domain`, forest
  mode `Windows2025Forest`. That is this version's default for a new forest.
- **The four services run** (`NTDS`, `DNS`, `Kdc`, `Netlogon`), the DNS client points at
  the loopback address, and `SYSVOL` and `NETLOGON` are shared.
- **The service-record lookup came back with this DC's own address** in its additional
  section.
- **The old resolver became the forwarder,** with root hints on as well.
- **`dcdiag /q` failed two tests, and both were read before going on.** `DFSREvent` reports
  warning or error events since `SYSVOL` was shared. `SystemLog` reports an update that
  failed to install during section 6, before the promotion.
- **The update failure was a first try that the retry fixed.** The update client logged
  the failure (event 20) and, 52 seconds later, a success (event 19) for the same update,
  and `Get-HotFix` lists it. `SystemLog` fails on any error in the hour before it runs,
  whatever its subject, so it clears by itself.
- **The replication log held one warning among nine information events:** event 6016 at
  the moment `SYSVOL` was set up, followed five minutes later by event 6018. The message (read 2026-12-07 at runbook 04
  section 1): "The DFS Replication service failed to update configuration in Active
  Directory Domain Services. The service will retry this operation periodically," on the
  DC's own `DFSR-LocalSettings` object, error 1355, "the specified domain either does not
  exist or could not be contacted." The domain was minutes old and not yet answering for
  itself; the retry succeeded, which is the 6018.

Section 8a and 8b, the fetch and the closing:

- **All three files arrived as expected.** Both installers carry a `Valid` signature and
  all three hashes equal the ones read on a second machine over a second connection.
- **Sysmon is 15.22,** one release past the 15.21 on the Phase A endpoint. The address has
  no version in it, so a later fetch gets a later Sysmon.
- **The two closing rules were accepted on a running VM** and the adapter now holds five.
- **The way out is closed and the agent path is not.** The public test that read `True` in
  section 5 now reads `False`, ping included, and the SOC host's event port still reads
  `True`. This was the first run of the closing pair on any VM.

Section 8c, the fence from the DC's side:

- **Nineteen probes, nineteen as wanted.** The host read `False` on four ports at its range
  address and four at its LAN address. The router, a second LAN device and the SOC host's
  other four ports read `False`. The SOC host's two agent ports read `True`.
- **The first IPv6 probe tested nothing.** It carried the host's zone number, and a zone
  names an interface on the machine sending the packet. With no such interface on the DC
  the probe fails before a packet leaves. This is the same slip the attacker VM's first run
  made, in a second form: copy the address, never the `%` and number after it.
- **Sent again with the DC's own zone, the host never answered.** The DC's neighbour table
  holds the host's link-local address as `Unreachable`, beside the multicast group a
  machine joins to ask "who has this address". So the question was asked on the right
  interface and nothing replied. With no neighbour there is no connection to refuse.

Section 8c, the attacker's view:

- **From the attacker VM every probed port on the DC read `open`:** DNS, Kerberos, the RPC
  endpoint mapper, LDAP, SMB, LDAP over TLS and the global catalog, in under a second. The
  LDAP over TLS port listens although no certificate authority exists yet.
- **So the fence is one-way, as designed.** The DC cannot reach out of the range, and the
  attacker inside the range can reach the DC.
