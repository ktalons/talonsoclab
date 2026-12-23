# Host watchdog: a frozen box reboots itself

> **What this does:** hands the box's hardware watchdog to systemd and turns a kernel lockup
> into a panic and a reboot. A hard freeze then costs a few minutes instead of the hours until
> someone reaches the power button.
>
> **Why it matters for a SOC:** a frozen manager collects nothing and alerts on nothing,
> including about itself. Nothing in the stack can report its own host's death, so the host
> has to recover without being asked.
>
> Steps are tagged **[SSH]** (the box, over the session from [runbook 00](00-host-ubuntu-docker.md)).

---

## 0. Is there a hardware watchdog? — [SSH]

The whole runbook rests on a timer that lives outside the CPU. Check for one before changing
anything.

```bash
ls -l /dev/watchdog*
sudo wdctl
lsmod | grep -iE 'wdt|tco'
```

Want: `wdctl` names a hardware driver (`iTCO_wdt` on Intel chipsets) and a timeout.

On Ubuntu, `wdctl` usually answers "No default device is available" at first. The kernel
packages ship a blacklist (`/lib/modprobe.d/blacklist_linux_*.conf`) that keeps every watchdog
driver from loading on its own. A blacklist blocks only automatic loading, so load the driver
by name and read again:

```bash
sudo modprobe iTCO_wdt && sudo dmesg | grep -iE 'itco|wdt' | tail -5
ls -l /dev/watchdog*
sudo wdctl
```

Want: `Found a Intel PCH TCO device` in the kernel log and `Identity: iTCO_wdt` from `wdctl`.
If `modprobe` answers "No such device", or `wdctl` names `softdog`, **stop here**. `softdog` is a
kernel timer, so it dies with the kernel it is meant to watch. Look in the BIOS for a watchdog
or TCO setting first.

## 1. systemd feeds the watchdog — [SSH]

systemd opens the device and pets it every half period. When PID 1 stops running, the pets
stop and the hardware resets the machine.

The driver has to load at every boot, and `/etc/modules-load.d` cannot do it: systemd's loader
obeys the blacklist and logs `Module 'iTCO_wdt' is deny-listed (by kmod)`. A one-shot unit runs
`modprobe` by name instead, which the blacklist does not stop. PID 1 opens the device whenever
it appears, so the unit needs no ordering against the watchdog setting.

```bash
sudo tee /etc/systemd/system/itco-wdt.service >/dev/null <<'EOF'
[Unit]
Description=Load the iTCO hardware watchdog (Ubuntu deny-lists it)
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/modprobe iTCO_wdt
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now itco-wdt.service
systemctl is-active itco-wdt.service
sudo mkdir -p /etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=30s\nRebootWatchdogSec=10min\n' \
  | sudo tee /etc/systemd/system.conf.d/10-watchdog.conf
sudo systemctl daemon-reexec
systemctl show -p RuntimeWatchdogUSec -p RebootWatchdogUSec
sudo wdctl | grep -i timeout
```

Want: `active` for the unit, `RuntimeWatchdogUSec=30s`, `RebootWatchdogUSec=10min`, and `wdctl`
showing a 30-second timeout. `daemon-reexec` restarts PID 1 in place. It restarts no service, so
the containers keep running.

`RebootWatchdogSec` covers the other way a box hangs: a shutdown that never finishes. After ten
minutes the hardware forces the reboot.

## 2. A kernel lockup panics, and a panic reboots — [SSH]

The watchdog catches a box where PID 1 stopped. These three settings catch a kernel that is
still alive but stuck: a CPU spinning in the kernel (soft lockup) or with interrupts off (hard
lockup).

```bash
printf 'kernel.panic = 10\nkernel.softlockup_panic = 1\nkernel.hardlockup_panic = 1\n' \
  | sudo tee /etc/sysctl.d/90-panic-reboot.conf
sudo sysctl --system
sysctl kernel.panic kernel.softlockup_panic kernel.hardlockup_panic
```

Want: `10`, `1`, `1`. The trade-off is deliberate: a soft lockup that might have cleared on its
own now reboots the box instead. On a monitoring host, a reboot is better than a hang that may
never end.

## 3. A manager that comes up empty is restarted — [SSH]

When the stack starts with the host, the indexer and manager start together. On a busy start the
API can miss its start window (`wazuh-apid did not start correctly`, `2-manager: exited 1`), and
then no daemon runs while the container still reads `Up`. Docker sees nothing wrong, so nothing
restarts it. A calm restart starts all ten daemons.

| Piece | What it does |
|---|---|
| `systemd/soc-recon-manager-check.service` | Runs the check each time `docker.service` starts: at boot, and after a Docker upgrade. |
| `systemd/soc-recon-manager-check.sh` | Waits five minutes on one container start, then looks for three of the manager's daemons with `docker top`. Missing in two looks a minute apart, it restarts the container once. |
| Rule 100332, level 7 | `manager daemons were down after a start, restarted` |
| Rule 40704 | The check failed, or the manager is still down after its one restart. |

It leaves the manager alone when the container is stopped, when the process list cannot be read,
and while a Tier 2 backup hold stands ([runbook 09](09-tier2-backups.md), section 2). There is no
timer: an empty manager follows a Docker start, and auditd logs every command a timer would run.

Pull first, then install the rule file on the manager the way every config change goes in
(runbook 06, section 3). Then, from `deploy/soc-recon`:

```bash
sudo install -o root -g root -m 0755 systemd/soc-recon-manager-check.sh /usr/local/sbin/
sudo install -o root -g root -m 0644 systemd/soc-recon-manager-check.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable soc-recon-manager-check.service
sudo systemctl start soc-recon-manager-check.service
# then, about 6 min later:
journalctl -u soc-recon-manager-check.service -n 5 --no-pager
```

Want: `manager daemons up, nothing done`.

Prove the repair once, with no backup run going. Stop the daemons inside the running container,
then start the check:

```bash
docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control stop
sudo systemctl start soc-recon-manager-check.service
# then, about 8 min later:
journalctl -u soc-recon-manager-check.service -n 5 --no-pager
docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status
```

Want: `manager daemons were down after a start, restarted`, ten daemons running, and rule 100332
in the dashboard.

## 4. What a watchdog reboot does

It is an ordinary boot. The stack starts the way it does after any power-on, and anything a
boot would install or run, this boot does too. The kernel log from before a freeze is usually
lost, so the first sign of a watchdog reboot is a short gap in `journalctl --list-boots` with no
clean shutdown at the end of the boot before it.

Not tested here: forcing a real freeze. `echo c | sudo tee /proc/sysrq-trigger` would prove the
whole path, but it crashes the kernel under a running indexer. Run it only during a planned
window with a fresh backup.

## Known gaps

- **Only a start is checked.** Daemons that die later, on a manager that started well, are not
  seen by this check.
- **A manager that stays down cannot alert about itself.** The failure line waits in the host's
  journal and reaches the manager once it is back. After any reboot, `wazuh-control status` is
  still the proof.

## Undo

```bash
sudo systemctl disable itco-wdt.service soc-recon-manager-check.service
sudo rm /etc/systemd/system.conf.d/10-watchdog.conf /etc/sysctl.d/90-panic-reboot.conf /etc/systemd/system/itco-wdt.service
sudo rm /etc/systemd/system/soc-recon-manager-check.service /usr/local/sbin/soc-recon-manager-check.sh
sudo systemctl daemon-reexec
sudo sysctl -w kernel.panic=0 kernel.softlockup_panic=0 kernel.hardlockup_panic=0
```

## Acceptance

- `wdctl` names a hardware watchdog driver, not `softdog`
- `itco-wdt.service` is `active`, `RuntimeWatchdogUSec=30s` and `RebootWatchdogUSec=10min` read
  back, and `wdctl` shows a 30-second timeout
- `kernel.panic`, `kernel.softlockup_panic` and `kernel.hardlockup_panic` read `10`, `1`, `1`
- Every container still `Up` after `daemon-reexec`, and every agent Active
- The manager check reads `manager daemons up, nothing done` on a healthy start, and the planted
  stop in section 3 ends in one restart and rule 100332
- After a reboot, the same reads come back without running anything by hand
