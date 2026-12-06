# Range media: the images the domain is built from, fetched and pinned

> **What this does:** fetches the three install images the range is built from, puts them
> where the hypervisor can read them, and records each one's SHA-256 so the range can be
> rebuilt later from the same bits.
>
> **Why it matters for a SOC:** a result is only worth publishing if someone else can
> reproduce it. "Windows Server" is not a version. A detection that fires on one build can
> miss on the next, so every published chain result names the exact images it ran on.
>
> Steps are tagged **[MAC]**, **[WIN]** (the Hyper-V host) and **[BOX]** (the SOC host).
> Real names and addresses are placeholders.
>
> **Run 2026-12-05.**

---

## 0. What is fetched, and what an evaluation is

| VM | Image | Evaluation |
|---|---|---|
| Domain controller with the CA | Windows Server 2025, Standard, Desktop Experience | 180 days |
| Member server | Windows Server 2025, Standard, Server Core | 180 days |
| Workstation | Windows 11 Enterprise LTSC 2024 | 90 days |
| Attacker | Kali Linux, the prebuilt Hyper-V image | none |

One Server ISO serves both servers: the edition and the install option (Core or Desktop
Experience) are picked inside Setup.

An evaluation is a full install that runs for a fixed time with no product key. Three terms
shape the build:

- **It must activate over the internet in its first 10 days,** or it shuts itself down. So a
  victim is installed and activated before the range's way out is closed, and only then is
  anything weak planted on it.
- **It expires.** A server lasts 180 days and the workstation 90. This range does not rearm
  an evaluation. A VM whose time ends is rebuilt from its runbook.
- **A domain controller on an evaluation cannot be converted to a retail install.** That is
  fine here: no key is ever entered.

## 1. Make the folder — [WIN]

Install media lives on the large data volume. Running virtual disks do not: they stay on the
system's NVMe volume, which is faster, carries NTFS permissions and cannot be unplugged
from under a running domain controller.

```powershell
New-Item -ItemType Directory -Path D:\range\iso
```

## 2. Fetch the images — [WIN]

In a browser on the host, save all three into `D:\range\iso`:

1. **Windows Server 2025.** The Evaluation Center page for Windows Server 2025, the
   **ISO**, English, 64-bit. The page asks for a registration form first.
2. **Windows 11 Enterprise LTSC 2024.** The Evaluation Center page for Windows 11
   Enterprise, the entry named **Windows 11 Enterprise LTSC 2024, x64 ISO**. Not the
   current-release entry above it.
3. **Kali Linux.** The Kali download page, **Virtual Machines**, the **Hyper-V** 64-bit
   image. Copy the SHA-256 the page shows beside it.

## 3. Hash and pin — [WIN], [MAC]

```powershell
Get-FileHash D:\range\iso\* -Algorithm SHA256 | Format-List Path, Hash
Get-ChildItem D:\range\iso | Format-Table Name, Length
```

- **Kali:** the hash must equal the one its download page published. If it differs, delete
  the file and fetch it again.
- **The Microsoft ISOs:** the Evaluation Center publishes no hash to compare against. The
  pin records what was fetched over HTTPS from Microsoft. It proves a later copy is the same
  file. It does not prove more than that.

The three names, sizes and hashes go into the [image pin file](../images.json), with each image's
build number added once the VM built from it reports one.

## 4. What it showed here

- **The Kali hash equalled the published one.** The two Microsoft ISOs have no published
  hash, so their pins record what was fetched and nothing more.
- **The file names carry the media builds:** `26100.32230` for the Server ISO and
  `26100.1742` for the LTSC ISO. Both are the same Windows core, 26100, many months of
  fixes apart. The installed build is read again once each VM is up.
- **Hashing from a USB disk is slow the first time.** The first pass over about 17 GB took
  some 16 minutes, with two readers on the disk at once. A repeat pass finished in under a
  minute, served from the host's file cache. A remote command that timed out on the calling
  side kept running on the host. Size a slow read before sending it.
- **The checksum file's signature was checked too.** A hash that matches a checksum file
  proves the download matches that file. Only the file's GPG signature ties it to Kali:

  ```bash
  curl -sSLO https://cdimage.kali.org/kali-<version>/SHA256SUMS
  curl -sSLO https://cdimage.kali.org/kali-<version>/SHA256SUMS.gpg
  curl -sS https://archive.kali.org/archive-key.asc | gpg --import
  gpg --fingerprint 827C8569F2518CC677FECA1AED65462EC8D5E4C5
  gpg --verify SHA256SUMS.gpg SHA256SUMS
  ```

  Want: `Good signature`, and the fingerprint Kali's own documentation prints. The warning
  that the key is "not certified with a trusted signature" is expected: it says no one in
  this keyring has vouched for the key, which is why the fingerprint is compared by eye.
