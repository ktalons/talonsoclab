# The certificate authority: an enterprise CA on the domain controller

> **What this does:** adds Active Directory Certificate Services to `DC01` and makes it an
> enterprise root certification authority for the domain, then reads back what Windows
> chose when nothing was named.
>
> **Why it matters for a SOC:** a domain's certificate authority issues the certificates
> that machines and people use to prove who they are, Kerberos included. A certificate
> template set up loosely lets a standard user ask for a certificate that says they are an
> administrator, and that certificate keeps working after a password reset. The second half
> of this phase's attack chain goes through here, so the defender has to know what a
> healthy CA looks like first.
>
> Steps are tagged **[WIN]** (the Hyper-V host), **[DC]** and **[KALI]**. Real names and
> addresses are placeholders: `<dc-ip>`, `<domain>`, `<domain-label>` (its first label) and
> `<netbios-name>`.
>
> **Run in full 2026-12-07, 18:35 to 19:30 MST, by hand; section 7 records it.** The cmdlet and its parameters were read
> from Microsoft's page for `Install-AdcsCertificationAuthority` the same day. That page
> gives no default for the CA's name, key length, hash or validity, so this runbook names
> none of them and section 5 reads back what they were. Output labels in the read-back are
> from memory and say so where it matters.

---

## 0. The order, and why it is this order

| Step | Why here |
|---|---|
| 1. Check who is signed in | an enterprise CA can only be installed by an Enterprise Admin |
| 2. Add the role | files only, from the install's own component store; nothing changes yet |
| 3. Test the install | `-WhatIf` shows what would happen and changes nothing |
| 4. Install the CA | the CA's name and key are fixed here and cannot be changed later |
| 5. Read it back | the defaults are recorded, not assumed |
| 6. The DC's own certificate | the first certificate this CA issues, and the one LDAPS uses |

**Before the member server, not after.** A machine that joins after the CA exists finds it
in the directory at once, and the member server's own check of the CA runs from there, so
the CA is there to answer the moment `SRV01` joins.

**On the DC, by choice.** A production domain keeps its CA on its own server,
because whoever holds the CA's private key can mint a certificate for any account. Here it
shares the DC to keep the range at four VMs. The consequence is named, not hidden: on this
range, taking the DC also takes the CA's key.

**After the quiet day.** The lab's quiet-day alert count (2026-12-07, UTC) was read before
anything here started.

## 1. Start both VMs, check who is signed in — [WIN], [DC]

On **[WIN]**, the Hyper-V host, in an administrator PowerShell:

```powershell
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
Start-VM dc01, kali
Get-VM dc01, kali | ft Name, State, Uptime
```

The first line asks whether Windows Update is waiting to restart the host. The quiet-day
read shows it working out of `SoftwareDistribution\Download` on Monday, and a host restart
mid-install would shut the DC down under the CA. Want: `False`. If `True`, stop and say so
before starting anything.

Want after the start: both `Running`. Then sign in to `dc01` as `<netbios-name>\Administrator`. In an
administrator PowerShell on the DC:

```powershell
whoami
whoami /groups | findstr /i "Enterprise"
```

Want: `<netbios-name>\administrator`, and a line for `<netbios-name>\Enterprise Admins`.
The account that created the forest is a member; Microsoft's page names that group as a
requirement for an enterprise CA.

**While the DC is up, one carried check from runbook 03** (its section 9 recorded event 6016
before the event's message had been read):

```powershell
Get-WinEvent -LogName "DFS Replication" | ? Id -eq 6016 | fl TimeCreated, Message
```

## 1b. What port 636 shows before the CA — [KALI]

Runbook 03 found 636 open with no CA. Read what it hands a client now, so section 6 has a
before and an after. Sign in to Kali, then:

```bash
date; timedatectl | grep -i "time zone"
openssl s_client -connect <dc-ip>:636 </dev/null 2>&1 | head -20
```

Want: the TLS handshake fails or shows no certificate, since nothing has issued one yet.
Record exactly what it says. The `date` line is the Kerberos check carried from runbook 03:
Kali showed `-0500`, and the clock itself (not the zone) has to sit within five minutes of
the DC's.

## 2. Add the role — [DC]

```powershell
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
```

This copies the CA's files, plus the **Certification Authority** and **Certificate
Templates** consoles, from the install's own component store. Like the directory service
in runbook 03, it should need no way out. If it asks for a source, stop: that is a finding,
not something to work around by reopening the way out.

Want: `Success` `True`, and `Restart Needed` `No`.

Only the CA itself is added. **Web enrollment** (`ADCS-Web-Enrollment`, a web page for
requesting certificates) is left out on purpose: it is a known relay target, and if the
chain needs it, it goes in later as a planted weakness with a manifest entry.

## 3. Test the install — [DC]

```powershell
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -WhatIf
```

`-WhatIf` describes the install and changes nothing. Want: one line saying what it would
do, and no error.

Two words in that command carry the whole design:

- **Enterprise** means the CA lives in Active Directory. It publishes itself in the
  directory, reads certificate templates from it, and checks each request against the
  requester's account. A **standalone** CA knows nothing of the domain.
- **Root** means its own certificate is self-signed: it is the top of the chain. A
  **subordinate** CA would have its certificate signed by another CA. One root is enough
  for a range this size.

## 4. Install the CA — [DC]

```powershell
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA
```

It asks to confirm; answer `Y`. It runs for under a minute and needs no restart.

Nothing else is named, for the same reason the forest took its default level in runbook
03: the range starts from Windows' defaults and records every change it makes to them. The
CA's name, key length, signing hash and lifetime are all chosen by Windows here, and they
cannot be changed later without rebuilding the CA.

Want: `ErrorId` `0`. A warning about the CA's web address or the CRL is read before going
on, not waved through.

## 5. Read it back — [DC]

```powershell
Get-Service CertSvc | ft Name, Status, StartType
certutil -ping
certutil -CAInfo name
certutil '-ca.cert' C:\lab\ca.cer
certutil -dump C:\lab\ca.cer | findstr /i /c:"Public Key Length" /c:"NotAfter" /c:"Algorithm" /c:"Subject:"
certutil -CATemplates
```

**The quotes around `'-ca.cert'` are needed in PowerShell.** Unquoted, the run on 2026-12-07
failed with certutil's "too many arguments": PowerShell split the switch at the period, so
certutil received `-ca` and `.cert` as two arguments. Quoting passes it whole. `cmd.exe` does
not split it.

Want:

- **`CertSvc` `Running`, start type `Automatic`.**
- **`certutil -ping`** answers that the CA's interface is alive. Runbook 05 runs the same
  check from the member server; here it only proves the local half.
- **The CA's name.** Record it exactly; it appears in every certificate it issues.
- **The CA certificate's key length, signing algorithm and end date.** Record all three in
  section 7. The `findstr` labels are from memory; if a line is missing, read the full
  `certutil -dump` output instead.
- **The templates this CA offers.** Record the list as it reads. These are Windows'
  defaults for a new enterprise CA, and they are the baseline every later template change
  is measured against.

The CA is also published in the directory, in the forest's configuration partition, so
every member can find it:

```powershell
$c = (Get-ADRootDSE).configurationNamingContext
Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$c" -Filter * | ft Name, ObjectClass
```

Want: one `pKIEnrollmentService` object named after the CA.

## 6. The DC's own certificate — [DC], [KALI]

A domain controller asks an enterprise CA for a certificate of its own without being told
to. Ask it to check now instead of waiting:

```powershell
certutil -pulse
Get-ChildItem Cert:\LocalMachine\My | ft Subject, Issuer, NotAfter
```

Want: a certificate for `DC01` issued by the CA's name from section 5. If none appears, wait
a few minutes and run both lines again; enrollment runs in the background.

Runbook 03 found port 636 (LDAP over TLS) open with no CA at all. That certificate decides
what a client on 636 is shown. From **[KALI]**:

```bash
openssl s_client -connect <dc-ip>:636 </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -enddate
```

Want: the DC's name as the subject and the CA's name as the issuer. If it prints nothing,
the DC has not yet bound the new certificate to LDAP; record what it showed, restart the
DC once, and read again.

## 7. What it showed here

Run 2026-12-07 from 18:35 MST, by hand.

Section 1:

- **The host had no restart waiting** (`RebootRequired` `False`), and both VMs read
  `Running` within 13 seconds of the start.
- **Signed in as `<netbios-name>\administrator`**, a member of
  `<netbios-name>\Enterprise Admins` (RID 519), enabled. The forest's creator holds the
  group, as the requirement said.
- **Runbook 03's event 6016 is read** and recorded there: a configuration update that
  failed with error 1355 while the new domain was not yet answering, and was retried.

Section 1b:

- **Port 636 before the CA: the TCP connection opens and the TLS handshake is reset.**
  `openssl s_client` printed `CONNECTED`, then `write:errno=104` (connection reset),
  `no peer certificate available`, 0 bytes read. So the DC listens on 636 but has nothing
  to present. Its `Verify return code: 0 (ok)` is not a pass: with no certificate there
  was nothing to verify.
- **Kali's clock is right; only its zone is not.** `date` read 20:38:03 EST, which is
  01:38:03Z, the minute of the run. Kerberos compares absolute time, so the `-0500` zone
  does not matter to it. The zone stays as shipped for now; logs from Kali read in New
  York time.

Sections 2 and 3:

- **The role installed from the component store, no source asked:** `Success` `True`,
  `Restart Needed` `No`, exit code `Success`.
- **What Windows chose when nothing was named,** read from `-WhatIf` before the install:
  common name `<domain-label>-DC01-CA` (the domain's first label, the host, `-CA`),
  distinguished name under the domain's own `DC=` components, validity **5 years**, provider
  `RSA#Microsoft Software Key Storage Provider`, **RSA 2048**, **SHA256**, database and log
  in `C:\WINDOWS\system32\CertLog`, no parent CA, no existing key or database overwritten.
  Five years outlives the DC's evaluation (2027-06-04), as the open item below expected.

Sections 4 and 5:

- **Installed, `ErrorId` `0`, no warning,** about 19:11 MST. `CertSvc` `Running`,
  `Automatic`. `certutil -ping` from the DC itself: `ICertRequest2 interface is alive
  (16ms)`.
- **As installed, equal to the `-WhatIf`:** name `<domain-label>-DC01-CA`; signature
  `sha256RSA`; public key RSA 2048 bits; valid from 2026-12-08 02:01:23Z to 2031-12-08
  02:11:21Z (read from the certificate itself; `-dump` shows the end in local time). The
  start sits about ten minutes before the install, so the CA dated its own certificate
  back; why was not looked up. `CA cert[0]: 3 -- Valid`.
- **The quoted `'-ca.cert'` worked,** which confirms the split described above.
- **Default templates, eleven, as read:** `DirectoryEmailReplication`,
  `DomainControllerAuthentication`, `KerberosAuthentication`, `EFSRecovery`, `EFS`,
  `DomainController`, `WebServer`, `Machine`, `User`, `SubCA`, `Administrator`. Each
  line ends `Auto-Enroll: Access is denied`. My reading, from memory: that is the
  signed-in account's own automatic-enrollment right on each template, not a fault. To be
  checked against the templates' permissions in M2, where it matters.

Section 5, the directory, and section 6:

- **The CA is published:** under `CN=Enrollment Services` in the configuration partition,
  one `pKIEnrollmentService` named `<domain-label>-DC01-CA` beside the container itself.
- **The DC holds its own certificate:** subject `CN=DC01.<domain>`, issued by the CA,
  ending 2027-12-08 02:03:58Z, so one year. It was in the store right after
  `certutil -pulse`; whether the pulse or background enrollment fetched it, the read
  cannot tell. The CA's own certificate sits beside it in the machine store.
- **Port 636 after: Kali is shown the DC's certificate,** subject `CN=DC01.<domain>`,
  issuer the CA, the same end date. No restart was needed; the DC put the new certificate
  on LDAP by itself. Before the CA, the same command got a reset handshake and no
  certificate (section 1b).

## Notes after the run

- **No entry for the weakness manifest from this runbook.** No default was changed; section 5
  read back what Windows chose. Installing a role is not weakening a default; a loose
  template planted later is.
- **The CA's end date beside the evaluation's.** The DC's evaluation ends 2027-06-04 and the
  CA's certificate outlives it. The range is rebuilt before that matters; recorded so nobody
  reads it as a gap.
- **The member server's check passed** in runbook 05 section 9: found through the directory
  and pinged by name, its interface alive.
