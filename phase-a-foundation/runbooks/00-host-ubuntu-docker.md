# Phase 0.1 — Host: Windows → Ubuntu Server + Docker

> **What this does:** wipes the OEM Windows install off the HP EliteDesk mini, puts
> Ubuntu Server on it, and preps the host for the Wazuh stack — Docker, the kernel parameter
> the indexer needs, and a LAN-only firewall.
>
> **Why it matters:** everything after this is driven over SSH. This is the only step that
> requires standing at the box, so it ends by handing control to a key-based SSH session.
>
> Steps are tagged **[KEYBOARD]** (no OS = no SSH yet) and **[SSH]**.
>
> **Completed 2026-07-11.** Target: EliteDesk mini · 6-core i5 · 16 GB · 256 GB NVMe →
> hostname `talonsoclab`, one non-root login user. As installed: Ubuntu Server **26.04 LTS**.

---

## 1. BIOS — [KEYBOARD]

The box lives on a UPS, so set the always-on posture while you're in here:

- **Advanced → Boot Options → After Power Loss → Power On**
- Disable **S5 Maximum Power Savings** (it can power down the NIC PHY)

Secure Boot can stay on; Ubuntu supports it.

## 2. Ubuntu Server installer — [KEYBOARD]

Guided install, wiping the whole disk. Three choices that matter:

| Screen | Choice | Why |
|---|---|---|
| Storage | Entire disk, guided | **Then edit `ubuntu-lv` to the max size.** Guided LVM only allocates ~half the disk by default, and the indexer needs all 256 GB. |
| SSH Setup | ✅ Install OpenSSH server | This is the step that makes the rest of the build remote. Import your key from GitHub here. |
| Featured snaps | None | Keep it lean. Docker comes from apt. |

Record the interface MAC from the network screen — you need it for the DHCP reservation later.

## 3. Host prep — [SSH]

```bash
# Kernel parameter the Wazuh indexer requires
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo sysctl --system && sysctl vm.max_map_count      # expect >= 262144

# Docker Engine + compose plugin, official apt repo
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt update && sudo apt -y install docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker talon                        # log out/in to take effect

# UFW — deny inbound by default, SSH from the admin machine only
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from <admin-ip> to any port 22 proto tcp
sudo ufw enable && sudo ufw status verbose
```

ufw guards the host itself, which here means SSH. It does not guard the stack: Docker forwards
a published port to its container, and a forwarded packet never meets ufw. Section 6 limits
those ports once the stack is up.

## 4. Pin the IP — [SSH]

DHCP reservation on the router against the interface MAC. Everything downstream references
this address, so a moving IP means stale `known_hosts` entries and re-touching every doc.

## 5. Updates and reboots — [SSH]

*Added 2026-10-23 (S0.7).* Ubuntu's `unattended-upgrades` runs daily from
`apt-daily-upgrade.timer` (06:00 UTC plus up to an hour of random delay). It installs security
updates, kernels included, and **never reboots the box**: `Unattended-Upgrade::Automatic-Reboot`
stays at its default of off. `wazuh-agent` is on its `Package-Blacklist` and held with
`apt-mark hold` (runbook 05).

Reboots stay manual on purpose. Every reboot brings the manager back by a plain start. Since F7
that start installs the checkout (`docker-compose.yml` GOTCHA 2), so a rule pulled but never
installed goes live on the reboot. Before F7 the init stopped before its config copy (the
multigroups trap). An automatic reboot could also land in the middle of a Tier 2 run, where the
backup hold keeps that start from installing anything (runbook 09, § 2).

A manual policy goes stale without telling you. In September unattended-upgrades moved the
kernel from -27 to -34, and only a project review noticed. So a daily check turns a pending
reboot into an alert:

| Piece | What it does |
|---|---|
| `systemd/soc-recon-reboot-check.sh` | Reads `/run/reboot-required` (written by `update-notifier-common`) and compares the running kernel with the newest `/boot/vmlinuz-*`. Prints one line, writes nothing. |
| `systemd/soc-recon-reboot-check.timer` | 08:00 UTC, after unattended-upgrades, and 5 min after every boot. |
| Rule 100330, level 3 | `no reboot required: running=<release>`, the daily all-clear. |
| Rule 100331, level 7 | `reboot required: running=... newest=... flag=... pkgs=...` |
| Rule 40704 | The unit failed. `OnFailure=` covers a kill or an exec error. |

The line reaches the manager through agent 002's journald localfile, the same path as the job
age rules (runbook 06, section 6).

### Install

Pull first, then install the new rule file on the manager the way every config change goes in
(runbook 06, section 3, a force-recreate). Then, from `deploy/soc-recon`:

```bash
sudo install -o root -g root -m 0755 systemd/soc-recon-reboot-check.sh /usr/local/sbin/
sudo install -o root -g root -m 0644 systemd/soc-recon-reboot-check.service \
  systemd/soc-recon-reboot-check.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start soc-recon-reboot-check.service
journalctl -u soc-recon-reboot-check.service -n 3 --no-pager   # the one line
sudo systemctl enable --now soc-recon-reboot-check.timer
systemctl list-timers 'soc-recon-*'      # four timers, each with a NEXT time
```

`soc-recon-unit-failed@.service` is already installed (runbook 08, section 1).

A manual `apt upgrade` that takes `docker-ce` or `containerd.io` restarts the Docker daemon, and
every container comes back by a plain start, the same as after a reboot. Treat it like one: a
checkout that matches what is installed, no Tier 2 run going, then the init check below. Both come from Docker's own repo, which
unattended-upgrades does not track by default, so only a manual upgrade does this.

A `docker-ce` upgrade is also when to check the four AppArmor profiles. They are copies of the
default profile Docker builds for one release, and a newer release can add rules the copies
do not have. The check is two commands in
[`deploy/soc-recon/apparmor/README.md`](../../deploy/soc-recon/apparmor/README.md). Nothing
alerts when it is skipped.

### A controlled reboot

When 100331 fires, reboot when no Tier 2 run is going, the checkout matches what the manager has
installed (runbook 06 § 3's loop prints nothing), and you can watch it come back:

```bash
sudo reboot
# then, about 10 min later:
uname -r                                  # the newest kernel
docker compose ps                         # four containers, healthy
docker compose logs -t --since 15m wazuh.manager | sed -n '/0-wazuh-init: executing/,/0-wazuh-init: exited/p'
```

The manager's init says `exited 0`, after `Left /var/ossec/var/multigroups empty: no restore
source, ...`, `Identified Wazuh configuration files to mount...` and the copy lines, with every
other permanent path reported as already mounted. An `exited 75` with the line
`Backup hold /srv/tier2/HOLD is in place...` means a Tier 2 hold stands: see runbook 09, § 2.
Before F7 the accepted line was `exited 1`, after the failed multigroups copy from `data_tmp`.
Any other error is a real failure. Check that all three agents are Active in the dashboard,
and that 100330 fires about 5 min after boot.

## 6. Limit the published ports — [SSH]

Do this after the stack is running.

Port roles: `443` dashboard, `1514` agent data, `1515` agent enrollment, `55000` Wazuh API.

| Piece | What it does |
|---|---|
| `systemd/soc-recon-ports.sh` | Replaces the `DOCKER-USER` chain in one commit: `443` and `55000` from the admin sources, `1514` and `1515` from the agent sources, everything else arriving on the LAN interface for a container dropped. |
| `systemd/soc-recon-ports.service` | Runs it each time `docker.service` starts. A reboot empties the chain. |
| `/etc/default/soc-recon-ports` | The interface and the addresses. It lives on the box only and is never committed. |

Write the settings file. `ADMIN` and `AGENTS` each take one or more IPv4 addresses or
networks, separated by spaces:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/default/soc-recon-ports
sudoedit /etc/default/soc-recon-ports
```

```text
IF=<lan-interface>
ADMIN=<admin-ip>
AGENTS=<lan-subnet>/24
```

Install and run, from `deploy/soc-recon`:

```bash
sudo install -o root -g root -m 0755 systemd/soc-recon-ports.sh /usr/local/sbin/
sudo install -o root -g root -m 0644 systemd/soc-recon-ports.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable soc-recon-ports.service
sudo systemctl start soc-recon-ports.service
journalctl -u soc-recon-ports.service -n 3 --no-pager
sudo iptables -S DOCKER-USER
```

Want: `published ports limited on <lan-interface>: 1 admin, 1 agent sources`, and a chain that
ends in `-j DROP`.

Then prove it from outside the box:

- From the admin machine: `443` and `55000` open.
- From any other LAN machine: `443` and `55000` filtered, `1514` open.
- Ten minutes later every agent still reads `Active`. An agent that arrives from a network
  outside `AGENTS` goes `Disconnected`: add its source to `AGENTS` and start the unit again.

Limits:

- **A bad settings file changes nothing.** The script exits 1 and leaves the chain as it was;
  stock rule 40704 alerts on the failed unit.
- **Between a reboot and this unit, the chain is empty.** For those seconds the published ports
  answer whoever can reach the box.
- **IPv4 only.** The stack publishes on IPv6 as well, through Docker's proxy on the host, and ufw
  denies that path by default.
- **`ADMIN` is an address.** If the admin machine's address changes, the dashboard and API stop
  answering it until the file is edited. Reserve the address on the router.

To take it out: `sudo iptables -F DOCKER-USER`, then disable the unit and remove its two files.

## Acceptance — Phase 0.1

- [x] Ubuntu Server 26.04 LTS booting, Windows gone
- [x] `ssh talon@<box-ip>` logs in with key, no password prompt
- [x] `sysctl vm.max_map_count` ≥ `262144` (26.04 defaults to 1048576)
- [x] `docker compose version` succeeds; the login user in the `docker` group
- [x] `ufw status` → deny incoming, one allow: 22 from the admin machine
- [ ] `iptables -S DOCKER-USER` ends in `-j DROP`; dashboard and API answer the admin machine only
- [x] Box IP pinned by DHCP reservation and recorded

Next: [`01-network-switch-cutover.md`](01-network-switch-cutover.md), then the stack itself
(`deploy/soc-recon/README.md`).
