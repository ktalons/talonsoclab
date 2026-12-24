# The range switch and its fence: a network for the domain that touches nothing else

> **What this does:** gives the range its own virtual network on the Hyper-V host, lets it
> reach out through the host by NAT, and fences it so nothing weak inside can be reached
> from the home LAN and nothing inside can reach the host's own services.
>
> **Why it matters for a SOC:** the range is weak on purpose. A lab that plants a
> Kerberoastable account next to the family's laptops is not a lab, it is an exposure. The
> fence is built before the first victim exists, and every side of it is tested, not assumed.
>
> Steps are tagged **[MAC]**, **[WIN]** (the Hyper-V host), **[BOX]** (the SOC host) and
> **[KALI]** (the attacker VM of runbook 02).
> Real names and addresses are placeholders: `<range-subnet>` is the range's /24 and
> `<range-gw>` is the host's address on it.
>
> **Built and tested 2026-12-05** with the attacker VM. Sections 6 and 7 run again for each
> VM that joins the range.

---

## 0. Three kinds of virtual switch, and why this one is internal

| Type | Who is on it | Used here |
|---|---|---|
| External | VMs, the host and the physical LAN: a VM gets a LAN address | never for the range |
| Internal | VMs and the host only | yes |
| Private | VMs only, not even the host | no: agents must reach the SOC host |

An internal switch gives the host one new adapter, `vEthernet (<name>)`. That adapter is the
range's default gateway. Nothing on it is bridged to the physical network card.

Hyper-V already made a `Default Switch`. It is internal with its own NAT and DHCP, it picks
a new subnet when it likes, and it cannot be fenced the same way. The range never uses it.

## 1. Create the switch — [WIN]

```powershell
New-VMSwitch -Name range -SwitchType Internal
Get-NetAdapter -Name "vEthernet (range)"
```

Want: the switch, and a new adapter that is `Up`.

## 2. Give the host its gateway address — [WIN]

```powershell
New-NetIPAddress -InterfaceAlias "vEthernet (range)" -IPAddress <range-gw> -PrefixLength 24
```

No default gateway and no DNS server are set on this adapter. The host must never route its
own traffic into the range or ask the range's domain controller for names.

## 3. Fence the host from the range — [WIN]

A Windows host's services, such as SMB, RPC and any remote access it offers, listen on every
address the host has, and it just gained one inside the range. This rule goes in before any VM is attached:

```powershell
New-NetFirewallRule -DisplayName "range: block all inbound to host" -Direction Inbound -InterfaceAlias "vEthernet (range)" -Action Block
```

In Windows Firewall a block rule wins over any allow rule, so this holds whatever else is
allowed on the host. It filters traffic addressed to the host itself. It does not filter
traffic the host forwards for the range; that is section 6.

## 4. Add the NAT — [WIN]

```powershell
New-NetNat -Name range-nat -InternalIPInterfaceAddressPrefix <range-subnet>
```

NAT rewrites a range address to the host's LAN address on the way out and remembers the
conversation so the answer finds its way back. It makes no way in: with no port mapping, a
device on the LAN has no address to send to and no route to the range.

## 5. Measure the fence as it stands — [KALI]

Run from the attacker VM (runbook 02) before any per-VM rule exists. This is the control
run. A test that has never failed proves nothing, so the same probes run twice: once now,
where some are expected to get through, and again after section 6, where they must not.

`<host-lan-ip>` is the host's address on the home LAN, `<router-ip>` the home router,
`<soc-ip>` the SOC host.

```bash
nmap -Pn -p 22,135,445,3389,5985 <range-gw>
nmap -Pn -p 22,135,445,3389,5985 <host-lan-ip>
nmap -Pn -p 53,80,443 <router-ip>
nmap -Pn -p 22,443,1514,1515,9200,55000 <soc-ip>
curl -sI https://www.kali.org | head -1
nmap -6 -Pn -p 22,135,445,3389,5985 <host-range-ipv6>%eth0
```

`<host-range-ipv6>` is the host's link-local address on the range adapter, read on **[WIN]**:

```powershell
Get-NetIPAddress -InterfaceAlias "vEthernet (range)" -AddressFamily IPv6 | Format-Table IPAddress
```

Leave off the `%` and the number after it; on Kali the zone is `%eth0`.

What each line asks:

1. **Can the range reach the host's services on its range address?** Want: every port
   `filtered`. This is the block rule of section 3 at work.
2. **Can it reach them on the host's LAN address instead?** Written before the run as "the
   packet still arrives on the range adapter, so the same rule should catch it". The run
   showed otherwise; see section 8. Until section 6 is applied, expect whatever the home LAN
   can open on the host.
3. **Can it reach the home router?** Expected now: yes. NAT forwards anything, and a
   forwarded packet is not "inbound to the host", so the block rule never sees it.
4. **Can it reach the SOC host, and on which ports?** Expected now: every open port answers.
5. **Can it reach the internet?** Expected now: an HTTP status line.
6. **Can it reach the host over IPv6?** Every interface gives itself a link-local IPv6
   address, the host's range adapter included, and a fence checked only on IPv4 is half
   checked. Want: every port `filtered`. The block rule names no address family, so it
   should cover both.

`-Pn` skips nmap's ping check. The host drops pings from the range, and without the flag
nmap would call it down and scan nothing.

Lines 2, 3 and 4 are the hole. NAT gives the range a way out, the home LAN is "out", and
the host's own LAN address is part of the home LAN. Section 6 closes it per VM.

## 6. Fence each VM's reach — [WIN]

Microsoft's pages do not say how these rules behave on a client edition of Windows or what
happens to traffic no rule names. Both were settled here by test, on the attacker VM, before
any other VM existed; section 8 has the answers.

**The rules go on a VM before its first start.** They are part of the VM's configuration
and can be added while it is off.

A port ACL is a rule on one VM's network adapter, enforced by the virtual switch before the
packet reaches the host's routing. `Outbound` means leaving the VM. The extended form adds
protocol, port and a weight; the rule with the larger weight is tried first.

The rule set every range VM gets, heaviest first:

```powershell
$vm = "kali"
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <soc-ip> -RemotePort 1514 -Protocol TCP -Weight 100 -Stateful $true
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <soc-ip> -RemotePort 1515 -Protocol TCP -Weight 99 -Stateful $true
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress <lan-subnet> -Weight 50
Get-VMNetworkAdapterExtendedAcl -VMName $vm
```

- **The two allow rules** let a VM's agent reach the SOC host's enrollment and event ports
  and nothing else there. `-Stateful` lets the replies back in without a second rule.
- **The deny rule** refuses the rest of the home LAN, the router and the host's LAN address
  included.

Closing the way out, run for a victim once it is activated and before anything weak is
planted on it:

```powershell
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress <range-subnet> -Weight 40
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress 0.0.0.0/0 -Weight 10
Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -RemoteIPAddress "::/0" -Weight 9
```

The allow for the range's own subnet comes first because these rules sit on the adapter:
without it, a deny-all would also cut one range VM off from another.

`0.0.0.0/0` means every IPv4 address and nothing else, and section 8 found that traffic no
rule names is allowed. The third line is the same deny for IPv6.

## 7. Test every side again — [KALI], [MAC], [BOX]

### 7a. The six probes of section 5, again — [KALI]

Want: the host `filtered` on its range address and its LAN address, the router `filtered`,
the SOC host open on 1514 and 1515 and `filtered` on everything else, the host not answering
over IPv6, and the public site still answering until the way out is closed.

### 7b. Every port, on every address the host holds — [KALI]

Five well-known ports are a sample. The claim is about all of them.

```bash
nmap -Pn -p- --min-rate 1000 <range-gw>
nmap -Pn -p- --min-rate 1000 <host-lan-ip>
ip -6 neigh show dev eth0
```

Want: 65,535 ports `filtered` on each address. The last line shows whether the host ever
answered a neighbour request over IPv6; `FAILED` beside its address means it did not, and
with no neighbour there is no connection to refuse.

### 7c. From the home LAN inward — [KALI], [MAC], [BOX]

NAT gives the LAN no address to send to. An attacker on the LAN does not need one: they can
add their own route to the range through the host and see whether the host forwards it. So
this test adds that route, tries a port that is really listening, and takes the route away.

Give the test something to find, on **[KALI]**:

```bash
python3 -m http.server 8000
```

From **[MAC]**:

```bash
sudo route -n add -net <range-subnet> <host-lan-ip>
nmap -Pn -p 8000 <kali-ip>
sudo route -n delete -net <range-subnet> <host-lan-ip>
```

From **[BOX]**:

```bash
sudo ip route add <range-subnet> via <host-lan-ip>
nc -zv -w 3 <kali-ip> 8000
sudo ip route del <range-subnet> via <host-lan-ip>
```

Want: `filtered` from the Mac and a timeout from the SOC host. Then stop the listener in
Kali with Ctrl-C.

## 8. What it showed here

Sections 1 to 4, read back after they were run:

- **The switch is internal and bound to no physical card.** `Get-VMSwitch` shows an empty
  `NetAdapterInterfaceDescription` for it.
- **The host's range adapter has an address and nothing else:** no default gateway, no DNS
  server. Windows files it under the Public firewall profile, the strictest, because a
  network with no gateway cannot be identified.
- **The block rule is on, for every profile and every protocol,** scoped to the range
  adapter alone.
- **The NAT is active with no static mapping.** No mapping means no way in.
- **`Forwarding` still reads Disabled on the adapter.** The NAT does its own forwarding;
  whether a VM can reach out is proven by a VM reaching out, in section 5.

Section 5, the control run from the attacker VM before any per-VM rule:

- **The host's range address was shut:** all five ports `filtered`. The block rule of
  section 3 does what it says.
- **The host's LAN address was not.** From the range, some of the five ports read `open` on
  `<host-lan-ip>`, the same answer a device on the home LAN gets. The block rule is scoped to
  the range adapter, and this traffic did not count as arriving there. The likely cause, not proven
  here: the NAT rewrote it first, so the host saw a connection from its own LAN address and
  applied the rules it applies to the home LAN. A rule on the range adapter fences the range address only. A
  scan of the gateway address alone would have passed with this path open.
- **The home router answered,** as expected with nothing in the way.
- **The internet answered:** an HTTP 200 by name, so the NAT forwards and the public
  resolver works, whatever the adapter's `Forwarding` field reads.
- **Two probes did not test what they were written for** and were run again: the SOC host
  probe was pointed at the attacker's own address, and the IPv6 probe carried the Windows
  zone number where Linux wants the interface name, `%eth0`.

Section 6 on the attacker VM, then the same probes again:

- **Extended port ACLs work on this client edition of Windows.** All three rules were
  accepted and read back as written.
- **The hole closed.** The host's LAN address went from answering to all five ports
  `filtered`. The router went from answering to `filtered`.
- **The SOC host went down to its two agent ports.** Before the rules, every service it
  offers the LAN answered from the range. After: 1514 and 1515 `open`, the rest `filtered`.
  The stateful allow lets the replies back in with no rule of their own.
- **Traffic no rule names is allowed.** The public site still answered with the rules on.
  So these three rules do not close the way out; the deny-all of section 6 does, and it has
  to be added on purpose.
- **Over IPv6 the host never answered,** before the rules or after. nmap reported the host
  down even with `-Pn`, which for a link-local target means the neighbour request itself
  went unanswered. The block rule of section 3 covers every protocol, IPv6 included.

Section 7 from the attacker VM and the Mac:

- **Every port on both of the host's IPv4 addresses read `filtered`:** 65,535 of 65,535 on
  the range address and on the LAN address.
- **The IPv6 result stands.** The host's own read of its link-local address equals the one
  that was probed, and the attacker's neighbour table held no entry for it. The right
  address was asked and nothing answered.
- **The LAN could not reach in, even with a route.** With a real listener on the attacker VM
  and a route to the range added on the Mac through the host, the listener's port read
  `filtered`. The route was removed afterwards and is gone.
- **A second LAN device was refused too:** four ports on the Mac read `filtered` from the
  attacker VM.
- **The SOC host could not reach in either.** With the same route added there, a connection
  to the listener timed out. The route was removed.

The lesson for the fence: the host has more than one address, and every one of them is
tested. The rule that fences the host from the range belongs on the VM's switch port, where
the packet is still addressed the way the VM sent it.
