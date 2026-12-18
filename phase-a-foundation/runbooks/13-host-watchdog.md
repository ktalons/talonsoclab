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

## 3. What a watchdog reboot does

It is an ordinary boot. The stack starts the way it does after any power-on, and anything a
boot would install or run, this boot does too. The kernel log from before a freeze is usually
lost, so the first sign of a watchdog reboot is a short gap in `journalctl --list-boots` with no
clean shutdown at the end of the boot before it.

Not tested here: forcing a real freeze. `echo c | sudo tee /proc/sysrq-trigger` would prove the
whole path, but it crashes the kernel under a running indexer. Run it only during a planned
window with a fresh backup.

## Known gaps

- **A busy boot can leave the manager up but empty.** When the stack starts with the host,
  the indexer and manager start together. `wazuh-control` can kill the API when it misses its
  start window (`wazuh-apid did not start correctly`, `2-manager: exited 1`), and then no daemon
  runs while the container still reads `Up`. A calm `docker compose restart wazuh.manager`
  starts all ten daemons. After any reboot, watchdog or not, read `wazuh-control status` before
  trusting the stack. An automatic retry has to tell this failure apart from the backup hold's
  held start, which also exits non-zero on purpose ([runbook 09](09-tier2-backups.md)).

## Undo

```bash
sudo systemctl disable itco-wdt.service
sudo rm /etc/systemd/system.conf.d/10-watchdog.conf /etc/sysctl.d/90-panic-reboot.conf /etc/systemd/system/itco-wdt.service
sudo systemctl daemon-reexec
sudo sysctl -w kernel.panic=0 kernel.softlockup_panic=0 kernel.hardlockup_panic=0
```

## Acceptance

- `wdctl` names a hardware watchdog driver, not `softdog`
- `itco-wdt.service` is `active`, `RuntimeWatchdogUSec=30s` and `RebootWatchdogUSec=10min` read
  back, and `wdctl` shows a 30-second timeout
- `kernel.panic`, `kernel.softlockup_panic` and `kernel.hardlockup_panic` read `10`, `1`, `1`
- Every container still `Up` after `daemon-reexec`, and every agent Active
- After a reboot, the same reads come back without running anything by hand
