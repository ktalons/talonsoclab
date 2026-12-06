# The attacker VM: Kali on the range, built before any victim

> **What this does:** extracts Kali's prebuilt Hyper-V disk, builds a VM around it by hand,
> attaches it to the range switch and gives it a fixed address.
>
> **Why it matters for a SOC:** the attacker is the first machine on the range because it is
> the instrument that tests the fence. Nothing weak attaches until a hostile machine on the
> same switch has tried the host, the home LAN and the internet and the results are written
> down. It is also the machine every later detection is measured against, so how it was
> built is part of the evidence.
>
> Steps are tagged **[WIN]** (the Hyper-V host) and **[KALI]** (inside the VM). Real names
> and addresses are placeholders: `<range-gw>` is the host's address on the range,
> `<kali-ip>` is the attacker's, `<public-dns>` is a public resolver.
>
> **Built 2026-12-05.**

---

## 0. Why the prebuilt image, and why not its script

Kali publishes a ready disk for Hyper-V with a script, `install-vm.bat`, that creates the VM
in one double-click. The disk is used here. The script is read and not run, for two reasons:

- **A downloaded script is read before anything runs it.** It is the only place the image's
  expected VM settings are written down.
- **It does not know about the range.** A generic script attaches the VM to whatever switch
  its author picked. On this host every VM adapter goes on the range switch and nowhere else.

## 1. Extract the disk — [WIN]

The archive stays on the data volume. The disk it holds goes to the system's NVMe volume,
where running virtual disks live.

```powershell
New-Item -ItemType Directory -Path C:\range\vm\kali-disk
tar -xf D:\range\iso\kali-linux-<version>-hyperv-amd64.7z -C C:\range\vm\kali-disk
Get-ChildItem C:\range\vm\kali-disk -Recurse | Format-Table FullName, Length
```

Want: one `.vhdx`, `install-vm.bat` and `create-vm.ps1`.

Windows ships `tar` (bsdtar), which reads 7z on recent builds. If it refuses the format,
open the archive in File Explorer, choose **Extract All** and point it at the same folder.

## 2. Read the bundled script — [WIN]

```powershell
Get-ChildItem C:\range\vm\kali-disk -Recurse -Filter install-vm.bat | Get-Content
Get-ChildItem C:\range\vm\kali-disk -Recurse -Filter create-vm.ps1 | Get-Content
```

The batch file is a wrapper. It asks for administrator rights, checks that Hyper-V is on
(and turns Windows features on if it is not), then runs `create-vm.ps1` with the execution
policy bypassed. The VM itself is defined in the PowerShell file.

Read that one for four things: the VM **generation**, what it does with **Secure Boot**, the
**memory and processor** values, and any `Set-VM` line. Section 3 uses generation 2 with
Secure Boot off, which is what this image's script sets. If a later image's script says
otherwise, stop: the VM is built to match the image.

- **Generation** is the virtual hardware model. Generation 1 is emulated BIOS with IDE.
  Generation 2 is UEFI with SCSI and no legacy devices. A disk built for one will not boot
  on the other.
- **Secure Boot** lets the firmware refuse a boot loader that is not signed by a key it
  trusts. Hyper-V trusts Microsoft's Windows key by default, so a Linux loader is refused
  unless Secure Boot is off or set to the template for other vendors.

## 3. Create the VM — [WIN]

Two ways to the same VM. Do one of them, then run the read-back at the end, which is the
same for both. The wizard shows what the choices are. The cmdlets show what the wizard is
doing, and they are what a rebuild script will call later.

| Choice | Hyper-V Manager | PowerShell |
|---|---|---|
| Name and folder | **Specify Name and Location** | `New-VM -Name`, `-Path` |
| Virtual hardware model | **Specify Generation** | `-Generation` |
| Memory | **Assign Memory** | `-MemoryStartupBytes`, `Set-VMMemory` |
| Switch | **Configure Networking** | `-SwitchName` |
| Disk | **Connect Virtual Hard Disk** | `-VHDPath` |
| Secure Boot | Settings, **Security** | `Set-VMFirmware` |
| Processors | Settings, **Processor** | `Set-VMProcessor` |
| Checkpoints, start and stop | Settings, **Management** | `Set-VM` |

### 3a. In Hyper-V Manager

Open **Hyper-V Manager** from Start and select the host in the left pane. In the **Actions**
pane choose **New**, then **Virtual Machine**.

1. **Specify Name and Location.** Name: `kali`. Tick **Store the virtual machine in a
   different location** and browse to `C:\range\vm`. This keeps the VM's configuration
   beside its disk and out of the default folder.
2. **Specify Generation.** Generation 2, if section 2's script agreed. This choice cannot
   be changed after the VM is made.
3. **Assign Memory.** Startup memory `3072` MB. Leave dynamic memory off: a fixed size makes
   the range's total a number that can be planned and measured.
4. **Configure Networking.** Connection: `range`. Never `Default Switch`. The adapter is
   attached at the moment the VM is made, so it never spends a second on another switch.
5. **Connect Virtual Hard Disk.** Choose **Use an existing virtual hard disk** and browse to
   the `.vhdx` under `C:\range\vm\kali-disk`. With an existing disk the wizard skips
   **Installation Options**: there is nothing to install.
6. **Summary.** Read it against this list, then **Finish**.

The wizard leaves four things at their defaults. Right-click the VM, choose **Settings**:

- **Security:** clear **Enable Secure Boot**. Hyper-V trusts Microsoft's Windows key by
  default, so Kali's boot loader is refused while it is on.
- **Processor:** number of virtual processors `2`.
- **Checkpoints:** clear **Use automatic checkpoints**. A client edition of Windows takes a
  checkpoint at every start unless told not to. Checkpoints on this range are taken on
  purpose and named.
- **Automatic Start Action:** **Nothing**. **Automatic Stop Action:** **Shut down the guest
  operating system**. A host reboot never brings a range VM up by itself.

The wizard's page names above are Microsoft's. The Settings labels are written from memory
of Hyper-V Manager and may read a little differently on a newer build; the read-back below
checks the result either way.

### 3b. In PowerShell

```powershell
$vhd = (Get-ChildItem C:\range\vm\kali-disk -Recurse -Filter *.vhdx).FullName
New-VM -Name kali -Generation 2 -MemoryStartupBytes 3GB -VHDPath $vhd -SwitchName range -Path C:\range\vm
Set-VMFirmware -VMName kali -EnableSecureBoot Off
Set-VMProcessor -VMName kali -Count 2
Set-VMMemory -VMName kali -DynamicMemoryEnabled $false
Set-VM -Name kali -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
```

Each line is one row of the table: `New-VM` is the wizard, and the four `Set-` lines are the
four Settings pages.

### 3c. One setting with no dialog, and the read-back

The bundled script sets an enhanced session transport, so the same is set here. Hyper-V
Manager has no control for it, so this line is run on either path:

```powershell
Set-VM -Name kali -EnhancedSessionTransportType HvSocket
```

Enhanced session carries the VM's screen, clipboard and audio over the hypervisor's own
socket between host and guest, not over the network. Kali's image ships the service that
answers it. With it on, text can be copied out of the VM, which is how test output leaves
the range without a network path.

The script also turns on the **Guest Service Interface** integration service, which lets the
host copy files into the guest. Nothing here needs it, so it stays off, as Hyper-V leaves it.

Read back what was built, whichever path made it:

```powershell
Get-VM kali | Format-List Name, Generation, MemoryStartup, DynamicMemoryEnabled, ProcessorCount, Path
Get-VM kali | Format-List AutomaticCheckpointsEnabled, AutomaticStartAction, AutomaticStopAction
Get-VMFirmware kali | Format-List SecureBoot
Get-VMNetworkAdapter -VMName kali | Format-Table VMName, SwitchName, MacAddress
```

Want: generation 2, 3 GB with dynamic memory `False`, 2 processors, automatic checkpoints
`False`, start action `Nothing`, Secure Boot `Off`, and one adapter whose `SwitchName` is
`range`.

## 4. Start it and sign in — [WIN], [KALI]

```powershell
Start-VM kali
vmconnect localhost kali
```

The image's first account and password are both `kali`. Change the password before anything
else:

```bash
passwd
```

A default credential is the first thing an attacker tries, and this range will hold machines
that are meant to be attacked.

## 5. Give it an address — [KALI]

The range has no DHCP server, so the VM comes up with no address. That is on purpose: every
address on the range is assigned and written down.

```bash
nmcli -t -f NAME,DEVICE con show
sudo nmcli con mod "Wired connection 1" ipv4.addresses <kali-ip>/24
sudo nmcli con mod "Wired connection 1" ipv4.gateway <range-gw>
sudo nmcli con mod "Wired connection 1" ipv4.dns <public-dns>
sudo nmcli con mod "Wired connection 1" ipv4.method manual
sudo nmcli con up "Wired connection 1"
ip -br addr
ip route
```

The first line prints the connection's real name; use it if it is not `Wired connection 1`.
The address goes in before the method, because `manual` with no address is refused.

Want: the address on `eth0` and one default route through `<range-gw>`.

DNS points at a public resolver for now. The home router's resolver is on the LAN, which the
fence refuses, and the range has no domain controller yet.

## 6. What it showed here

- **The batch file defines nothing.** `install-vm.bat` asks for administrator rights, checks
  the Hyper-V feature and would enable Windows features if it read as off, then runs
  `create-vm.ps1` with the execution policy bypassed. A double-click would have done all of
  that unseen.
- **`create-vm.ps1` builds a generation 2 VM with Secure Boot off,** 2,048 MB, 2 processors,
  an enhanced session transport of `HVSocket` and the Guest Service Interface on.
- **It attaches the VM to `Default Switch`, and creates a switch of that name if none
  exists.** That is the reason the script is read and not run: on this host every VM adapter
  goes on the range switch.
- **Differences kept on purpose:** the range switch, 3 GB fixed in place of 2 GB, no
  automatic checkpoints, no automatic start, Guest Service Interface off.

Sections 3 to 5, read back after they were run:

- **The VM matched the list on every line but one:** generation 2, 3 GB fixed, 2 processors,
  Secure Boot off, no automatic checkpoints, start action `Nothing`, one adapter on `range`.
  The stop action read `Save`, the default, where `ShutDown` was wanted. It is corrected
  with the VM off:

  ```powershell
  Set-VM -Name kali -AutomaticStopAction ShutDown
  ```

  Run against the running VM, the same line failed with `failed to modify settings` and the
  generic code `0x80041001`, and changed nothing. With the VM off the same line was accepted
  and the read-back showed `ShutDown`, so the running state was the cause.

  `Save` writes the VM's memory to a file when the host shuts down and reserves disk for it.
  `ShutDown` asks the guest to shut down cleanly. The read-back is what caught the
  difference, which is why it reads the result and not the clicks.
- **The adapter's MAC read `000000000000` before the first start.** A dynamic MAC is handed
  out from the host's pool when the VM first starts, not when it is made.
- **Kali took its fixed address** with one default route through the gateway and nothing
  else in the table.
- **The adapter also holds an IPv6 link-local address** (`fe80::`), as every interface does.
  The range has no IPv6 router and the NAT is IPv4 only, so it leads nowhere past the
  switch. The host's range adapter has one too, so the fence test in runbook 01 probes the
  host over IPv6 as well as IPv4.
