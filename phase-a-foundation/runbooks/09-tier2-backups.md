# Tier 2 backups: encrypted volume snapshots on an external drive

> Condensed public version. The full build log with dated evidence stays private.

> **What this does:** snapshots the four Docker volumes that hold the SOC's state, encrypts each
> archive with `age` on the box, copies the set to an external drive on the Mac, and proves every
> archive decrypts and matches the live manager before marking the backup good. The SIEM raises
> a level 10 alert when the newest good backup is over a week old.
>
> **Why it matters for a SOC:** git rebuilds the stack, not its state. Agent keys, FIM baselines,
> alert history and the indexer's security config live only in volumes, and a backup nobody
> checks lapses quietly.
>
> Steps are tagged **[MAC]** (the workstation with the drive) and **[BOX]** (SOC host). The box
> never holds the key that opens the archives, and no plaintext archive is written to any disk.

---

## 0. What gets backed up, and what does not

| Volume | Why it is in the set |
|---|---|
| `indexer_data` | alert history, saved dashboards, the indexer's security index and ISM policies |
| `wazuh_etc` | `client.keys`, `authd.pass`, the manager's config as installed, shared agent-group configs |
| `wazuh_queue` | agent databases, `rids` counters, FIM baselines, syscollector, keystore |
| `wazuh_api_configuration` | the manager API's config and certs |

The queue leaves out `vd`, `vd_updater`, `indexer` and `harvester`, about 12 GB that rebuilds
itself. Every other volume is image payload, generated at start, refetched, or already in the
indexer. The archives come to about 1.1 GB, and **a run stops the stack for about 3 to 4
minutes**.

## 1. Setup, once — [MAC] then [BOX]

Make the key pair on the Mac with `age` 1.4.0 or later. The private half never leaves it:

```bash
mkdir -p -m 700 ~/.config/talon &&
age-keygen -pq -o ~/.config/talon/tier2-identity.txt &&
chmod 600 ~/.config/talon/tier2-identity.txt &&
pub=$(age-keygen -y ~/.config/talon/tier2-identity.txt) &&
case $pub in age1pq1*) echo "$pub" ;; *) echo "not one post-quantum key"; false ;; esac
```

Want one `age1pq1` line. `age-keygen` never overwrites a file, so on a Mac that already has an
identity the block stops at once; a classic one is moved below, not made again.

The key is post-quantum: a hybrid of ML-KEM-768 and X25519, so an archive stays shut even to
someone who records it now and holds a quantum computer later. `-pq` asks for it by name, because
`age-keygen` 1.3 still makes a classic key by default. Its public key is one line of 1,959
characters. Both scripts refuse a classic `age1` key, and the Mac refuses to seal an archive whose
header names anything but one `mlkem768x25519` recipient.

Put a copy of the identity in the password manager (Tier 3 in PHOENIX). Losing it makes every
archive unreadable.

Then the seal key, also Mac only. The `age` recipient is public, so anyone who can write the
drive could encrypt a snapshot of their own. The backup signs what it verified, and the restore
reads nothing unsigned:

```bash
ssh-keygen -t ed25519 -N '' -C tier2 -f ~/.config/talon/tier2-sign
printf 'tier2 namespaces="tier2" %s\n' "$(cat ~/.config/talon/tier2-sign.pub)" >~/.config/talon/tier2-allowed-signers
```

Put the `tier2-allowed-signers` line in the password manager too; a restore on a new Mac needs
it. Neither key has a passphrase, and both rest on the Mac login. The tools refuse a seal key
with a passphrase, and a signers file that is not yours or that others can write. The seal stays
ed25519. The post-quantum key protects what the archives say; whether a seal is genuine still rests
on ed25519, which a quantum computer could forge by recovering the signing key from its public key.
That attack has to happen before a restore, not years later from a recording.

**Re-keying the seal.** For a key retired or lost but never read, append the new line with `>>`
and drop the old one once its three snapshots are pruned. For a key that may have been read,
remove the old line at once and take a new backup, because a signature carries no trusted time.
Either way, replace the password-manager copy the same day.

Each backup also appends a line to `~/.config/talon/tier2-sealed.log`, which the restore reads to
say whether a snapshot is the newest sealed. Copy it to the password manager now and then.

### `age` on the box

The box needs `age` 1.4.0. Ubuntu's package can lag (1.2.1 cannot encrypt to a post-quantum key),
so the box runs the upstream release, checked twice before it is installed: its Sigsum proof on the
Mac, against upstream's two release keys pinned here, and its SHA-256 on both machines, against
the value pinned here. Each block stops at the first failure, so nothing reaches the box or `sudo`
unchecked.

```bash
# [MAC], in a new empty folder; sigsum-verify comes from Homebrew's sigsum-go
d=$(mktemp -d) && cd "$d" &&
gh release download v1.4.0 -R FiloSottile/age -p 'age-v1.4.0-linux-amd64.tar.gz*' &&
printf '%s\n' \
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG' \
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS' \
  >age-sigsum-key.pub &&
sigsum-verify -k age-sigsum-key.pub -P sigsum-generic-2025-1 \
  age-v1.4.0-linux-amd64.tar.gz.proof <age-v1.4.0-linux-amd64.tar.gz &&
echo '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd  age-v1.4.0-linux-amd64.tar.gz' |
  shasum -a 256 -c - &&
scp age-v1.4.0-linux-amd64.tar.gz soc-host: && echo SENT
```

Want `age-v1.4.0-linux-amd64.tar.gz: OK`, then `SENT`.

```bash
# [BOX], in the login's home: check and unpack one private copy, install from it
d=$(mktemp -d) && cp age-v1.4.0-linux-amd64.tar.gz "$d/" && cd "$d" &&
echo '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd  age-v1.4.0-linux-amd64.tar.gz' |
  sha256sum -c - &&
tar -xzf age-v1.4.0-linux-amd64.tar.gz age/age &&
v=$(./age/age --version) && [ "$v" = v1.4.0 ] &&
sudo install -o root -g root -m 755 ./age/age /usr/local/bin/age &&
sudo apt remove -y age && hash -r && command -v age && age --version &&
cd && rm -rf -- "$d" age-v1.4.0-linux-amd64.tar.gz
```

Want `age-v1.4.0-linux-amd64.tar.gz: OK`, `/usr/local/bin/age`, then `v1.4.0`. Only `age` goes on the box: it encrypts and never
decrypts. The box script puts `/usr/local/bin` first on its PATH. This copy is outside apt, so
nothing updates it: watch upstream's releases, and treat a security fix to `age` as a priority
change, as for a held package. A new version means a new pinned hash here, checked the same way.

### The recipient

The box's `tier2.recipient` holds the identity's `age1pq1` line and nothing else. From the Mac, the
key is checked here first (one line, 1,959 characters), and the box replaces its file only after
the new one arrived whole as one `age1pq1` line, so a failure leaves the old recipient in place:

```bash
key=$(age-keygen -y ~/.config/talon/tier2-identity.txt | grep '^age1pq1') &&
[ "$(printf '%s\n' "$key" | wc -l)" -eq 1 ] && [ "${#key}" -eq 1959 ] &&
printf '%s\n' "$key" | ssh soc-host 'set -e; cd talonsoclab/deploy/soc-recon
  t=$(mktemp tier2.recipient.XXXXXX); trap "rm -f -- $t" EXIT
  cat >"$t"
  [ "$(wc -l <"$t")" -eq 1 ] && [ "$(wc -c <"$t")" -eq 1960 ] && grep -q "^age1pq1" "$t" ||
    { echo "REFUSED: not one post-quantum key"; exit 1; }
  [ ! -e tier2.recipient ] || { [ -f tier2.recipient ] && [ ! -L tier2.recipient ]; } ||
    { echo "REFUSED: tier2.recipient is not a plain file"; exit 1; }
  mv -f -- "$t" tier2.recipient; echo WRITTEN'
```

Want `WRITTEN`. Anything else exits non-zero and leaves the box's file as it was.

`tier2.recipient` is gitignored. The box reads it once per run and encrypts every archive to that
one checked value; it refuses anything but exactly one `age1pq1` key, before it stops anything.

### Moving a classic key to a post-quantum one

Snapshots taken before the move are encrypted to the old X25519 key, so keep it until they are
gone. Install `age` on the box first (above), then on the Mac make the new key and put both keys in
the one identity file, new first. The block runs once: it refuses unless the identity is exactly one
classic key, works in a private temporary file, and replaces the identity only after that file is
shown to hold exactly the two keys. On any failure the old identity is untouched and the new key's
file is removed:

```bash
cd ~/.config/talon && (
  set -eu; umask 077
  [ ! -e tier2-identity-pq.txt ] || { echo "tier2-identity-pq.txt is left from an earlier try"; exit 1; }
  old=$(age-keygen -y tier2-identity.txt)
  case $old in age1pq1*|*$'\n'*) echo "the identity is not one classic key"; exit 1 ;; esac
  tmp=
  trap 'rm -f -- tier2-identity-pq.txt ${tmp:+"$tmp"}' EXIT
  age-keygen -pq -o tier2-identity-pq.txt
  new=$(age-keygen -y tier2-identity-pq.txt)
  case $new in age1pq1*) ;; *) echo "not a post-quantum key"; exit 1 ;; esac
  tmp=$(mktemp tier2-identity.XXXXXX)
  cat tier2-identity-pq.txt tier2-identity.txt >"$tmp"
  both=$(age-keygen -y "$tmp")
  [ "$both" = "$(printf '%s\n%s' "$new" "$old")" ]
  mv "$tmp" tier2-identity.txt
  tmp=
  echo MOVED
)
```

`age -d` tries every key in the file, so the restore opens old and new snapshots alike, and the
backup accepts the box's recipient when it is one of the file's keys and post-quantum. **Replace the
password-manager copy now, before the next step:** until then the first post-quantum archive opens
only with the copy on this Mac. Then write the box's recipient (above), pull the checkout on the box,
and take a backup: it must seal.

The old key goes only when no archive needs it. Every later backup must have exited 0 (a failed
prune exits 3 and leaves an old snapshot), the box must hold no failed set (`ssh soc-host 'ls -d
~/tier2/*/.*.failed'` finds none), and every archive every snapshot on the drive names in its
`MANIFEST` must open with the new key alone. A snapshot folder that cannot be read, or has no
`MANIFEST`, stops the check, because the restore might need it. The drive and identity are the
backup's own defaults (`TIER2_VOLUME`, `TIER2_IDENTITY` override both). This prints `ALL-PQ` and
the count, or the first thing that still needs the old key:

```bash
dest=${TIER2_VOLUME:-$(head -n 1 ~/.config/talon/tier2-volume)}/talonsoclab/tier2 &&
id=${TIER2_IDENTITY:-$HOME/.config/talon/tier2-identity.txt} && (
  set -eu; umask 077
  pq=$(mktemp); trap 'rm -f -- "$pq"' EXIT
  grep '^AGE-SECRET-KEY-PQ-' "$id" >"$pq"
  [ "$(wc -l <"$pq")" -eq 1 ]
  n=0
  for d in "$dest"/*/*/; do
    [ -r "$d/MANIFEST" ] || { echo "UNREADABLE OR NO MANIFEST: $d"; exit 1; }
    while read -r _ f; do
      age -d -i "$pq" -- "$d/$f" >/dev/null || { echo "NEEDS THE OLD KEY: $d$f"; exit 1; }
      n=$((n + 1))
    done <"$d/MANIFEST"
  done
  [ "$n" -gt 0 ] && echo "ALL-PQ $n"
)
```

While the old key is kept, `age` 1.4 warns that a classic archive "could be decrypted by a
future quantum computer" each time the backup or the restore opens one. That is expected for the
snapshots taken before the move, and it stops once they are gone.

Then remove the old key's three lines (its two comments and its `AGE-SECRET-KEY-1` line) from
`tier2-identity.txt`, check that `age-keygen -y ~/.config/talon/tier2-identity.txt` prints only the
`age1pq1` line, and replace the password-manager copy again.

### The probe

The probe, its rules, its localfile and the read-only `/srv/tier2` bind ride the manager's config
mount. Install them the way runbook 06 section 3 installs anything, then:

```bash
docker compose exec -T wazuh.manager stat -c '%U:%G %a %n' /var/ossec/etc/probes/soc-recon-tier2-age.sh
docker compose exec -T wazuh.manager /var/ossec/etc/probes/soc-recon-tier2-age.sh
```

Want `root:root 755`, then `STALE tier2=none` until the first backup verifies.

## 2. Take a backup — [MAC]

The drive must be mounted at `/Volumes/<drive>`. The script reads that path from `TIER2_VOLUME`,
or from the first line of `~/.config/talon/tier2-volume`, which you write once with
`printf '%s\n' '/Volumes/<drive>' >~/.config/talon/tier2-volume`; with neither, it stops before
it touches the box. The drive's name is the workstation's own detail and stays out of the repo. The box is
reached through the ssh alias `soc-host`: add a `Host soc-host` entry to `~/.ssh/config`, or
export `TIER2_BOX=<your alias>` before running either script. Then:

```bash
cd ~/Projects/talonsoclab
tools/tier2-backup.sh
```

It stops at the first failure:

1. **Mac checks:** both keys are yours, mode 600; the box's recipient is one post-quantum
   `age1pq1` key the identity holds; the seal key matches the restore's signer. The drive is a real mounted volume with no link on the path and 4 GB free,
   rechecked before each write.
2. **On the box** (`deploy/soc-recon/bin/tier2-snapshot`): it refuses unless every service runs
   and matches the checkout (next section), starts its watchdog, writes the backup hold, stops the
   stack, and streams each volume through the manager image's `tar` into `age`. Then it releases
   the hold, brings the stack back with a **new** manager container, waits for
   `0-wazuh-init: exited 0`, and checks it again.
3. **Copy and verify:** `rsync` to `<drive>/talonsoclab/tier2/<project>/<stamp>/`, check
   `MANIFEST`, and require each of the four archives to name exactly one `mlkem768x25519`
   recipient in its header, fail `tar -tzf` raw, and pass `age -d | tar -tzf -`.
4. **Restore test and seal:** the archived `ossec.conf`, `rules/custom/` and
   `shared/*/agent.conf` must hash the same as the live manager's. Then `VERIFIED` and
   `VERIFIED.sig` are written, after each header is read once more for its one post-quantum
   recipient, signed in memory with `~/.config/talon/tier2-sign` over the box's
   own hashes.
5. **Mark and prune:** only now does the box get its marker. The drive keeps three snapshots and
   the box one. A failed delete exits 3.

Progress also goes to `~/tier2/<project>/last-run.log` on the box, so a dropped Mac session loses
nothing.

### A backup is never an install

The restart recreates the manager, and a recreate installs whatever the checkout holds. So before
the stop, the box script refuses on any difference between the running stack and the checkout:
the compose hash, the image ID behind the tag, every config-mount file against the init's copy
(runbook 06's loop), and every single-file bind against what its container sees, with a ctime
check for in-place edits. It names what differs. Install it (the manager: runbook 06 section 3;
another service: `docker compose up -d --force-recreate <service>`) or revert it, then back up
again. It also refuses a bad recipient, a leftover `.pending-restart` and a backup hold.

If the checkout changes during the run, the restart starts the old containers by saved ID instead
of recreating them, and the run fails. The old manager stays on its old config
(`0-wazuh-init: exited 75`) until you release the hold (next section). A second hash, a second
guard run and a ctime check catch later changes but cannot stop them: certs, the two cont-init
scripts and the indexer and dashboard configs are single-file binds re-read on any start. **Change
nothing on the box while a backup runs.**

The config-mount check covers content and new files only, because the init's `cp -r` installs
nothing else.

### The backup hold

Since F7 the manager runs its own copy of the init
([`wazuh/cont-init/0-wazuh-init`](../../deploy/soc-recon/wazuh/cont-init/0-wazuh-init)). Every
start installs the checkout: a recreate, a `restart`, a reboot, a Docker daemon restart. So a
`git pull` followed by any restart or reboot installs what was pulled. The commit gates are what
stand in front of a bad rule file.

A backup must not install, so the box script writes a hold before it stops the stack:
`deploy/soc-recon/state/tier2/HOLD`, exactly `hold <epoch>` and a newline, replaced by rename.
The manager sees it at `/srv/tier2/HOLD`. While anything of that name exists, a file, a link or a
folder, every start skips the config copy, runs the rest of the init, logs
`Backup hold /srv/tier2/HOLD is in place...` and exits 75. The hold is on disk, so a reboot or a
daemon restart in the stopped window finds it.

Only the run's own restart removes it: on unchanged inputs, compared again right before the
release, only when every step before that worked, and never once a round of that run took the
held path. A restart that fails after that point
writes it again. A held run, a crash, a failed restart and the watchdog's held restart all
leave it, and so does a reboot while the stack is stopped. One ending leaves none: a run cut
off, by a reboot or a power loss, in the seconds between the release and the new manager's
start. The recovery steps below begin with a look for that reason. While a hold stands a new
backup refuses, `bin/tier2-start` refuses, and the stuck-hold probe raises a level 10 alert
once it is over an hour old. To see and release it:

```bash
cd ~/talonsoclab/deploy/soc-recon
bin/tier2-hold status
```

`status` prints the hold's time, whether a run or its watchdog holds the lock, and any
`.pending-restart`. Under a hold it also names every file the stack mounts that changed after the
hold was written, read from the compose file's binds: `held` for a config-mount file, which
installs only after the release, and `NOT held` for a single-file bind outside it (a cert, either
cont-init script, the init, an indexer or dashboard config), which the next start of its service
reads whatever the hold says. A changed `docker-compose.yml` or `.env` is named too. If the
stack is not fully back, recover it first (next section). Then review
what the checkout changed since the last install (runbook 06 § 3's loop), revert what should not
go in, release, and install:

```bash
bin/tier2-hold release
docker compose up -d --no-deps --force-recreate --pull never wazuh.manager
docker compose logs wazuh.manager | grep '0-wazuh-init: exited'     # want exited 0
```

`release` refuses while a run or its watchdog holds the lock, while a run's `.pending-restart`
stands, as root, and for a folder of that name (look, then remove it by hand). It looks in every
project's folder under `~/tier2`, the scratch stack's included, and does not need the compose
file to render. Re-run the scratch
suite's held cases after a manager image change (runbook 02, § 5), and re-diff the owned init
against the new image's (its header has the command).

### When a run dies (Recovery)

An error, Ctrl-C or a dropped ssh session brings the stack back from the exit trap. For SIGKILL
or the OOM killer, a detached watchdog started before the stop restarts the stack if the run left
`~/tier2/<project>/.pending-restart` behind. A signal waits for the archive in progress, up to
about 100 s.

A box reboot mid-run kills the watchdog too, and the stack stays down. After a reboot, or when
`last-run.log` ends in `WARN: the stack is not fully back`, bring it back by hand. The paths
below are the live project's; the folder under `~/tier2` is the compose file's `name:`.

**Look before anything starts.** `status` lists every folder under `~/tier2` and must say
`snapshot lock: free` for each: while any says held, a run or its watchdog is still at work, so
wait.

```bash
cd ~/talonsoclab/deploy/soc-recon
bin/tier2-hold status
grep -E 'stopping the stack|backup hold written' ~/tier2/soc-recon/last-run.log
git status --short; git log -1 --format=%H
```

No `stopping the stack` line means the run died before it stopped anything. Then `docker compose
ps` shows every service running, the manager's init line is its older one, and all that is left
is to clear the records (last step below) and release a hold if one stands.

The `stopping the stack` line names the checkout the run began on, which the guard had just
matched to the running stack. A clean tree at that same commit means git holds nothing new to
install. Git does not see the ignored single-file binds (the certs, `authd.pass`, `.env`) or a
moved image tag: if you touched one since the run began, put it back first. Any start re-reads
every single-file bind, a held one included.

**A hold stands** (nearly every case). Start the containers the run saved, by ID, indexer first.
This is what the run's own held restart does: nothing is recreated, so no compose or image
change is applied, and the init installs no config-mount file and says `exited 75`. A run that
took the held path records it (`.pending-restart` ends in `held`) and stays held on every retry,
even after the change is put back: only you release it.

```bash
awk '{print $2}' ~/tier2/soc-recon/.restart-ids | xargs -n 1 docker start
```

No `.restart-ids` means a held restart already finished and removed it: start what is down by
the name `docker compose ps -a` shows, with `docker start <name>`. If `docker start` says a
container does not exist, a recreate removed it before it failed. Review the checkout as above,
then create that one service. Under the hold a new manager still installs no config-mount file
(`exited 75`), but it takes the compose file and the image tag as they are now:

```bash
docker compose up -d --no-deps --pull never <service>
```

**No hold stands.** The run died between writing `.pending-restart` and the hold, or between its
release and the new manager's start, or its log says `cannot write the backup hold`. The next
manager start installs whatever the checkout holds now. If the look above leaves any doubt,
write a hold by hand and take the held path instead; review at leisure, then release:

```bash
printf 'hold %s\n' "$(date +%s)" > state/tier2/HOLD
```

With no doubt left, recreate:

```bash
docker compose start wazuh.indexer
docker compose up -d --no-deps --force-recreate --pull never wazuh.manager
docker compose start
```

**Check, then clear.** Read the init line of this start only (an older boot's line is in the same
log). No line yet means the init is still running, so ask again. Want 75 under a hold, else 0.
If the compose file no longer renders, find the containers with
`docker ps -a --filter label=com.docker.compose.project=soc-recon` and use the manager's ID:

```bash
m=$(docker compose ps -q wazuh.manager); s=$(docker inspect -f '{{.State.StartedAt}}' "$m")
docker logs --since "$s" "$m" 2>&1 | grep '0-wazuh-init: exited'
docker compose ps
```

Clear the run's restart records only once every service is running, healthy where it has a
health check, and the init line is the one wanted. `bin/tier2-hold release` refuses until
`.pending-restart` is gone:

```bash
rm -f ~/tier2/soc-recon/.pending-restart ~/tier2/soc-recon/.restart-ids
```

If a hold stands, release it as in the section above: review, `bin/tier2-hold release`, recreate,
and want `exited 0`.

If the restart failed after all four archives were written, they stay on the box as
`~/tier2/<project>/.<stamp>.failed`, unpruned and unmarked: the freshest copy of the state. Take
a normal backup once the stack is back, then delete it. If recovery goes badly first, copy it to
the drive and restore from it (§ 4):

```bash
rsync -a <box>:tier2/soc-recon/.<stamp>.failed/ <drive>/talonsoclab/tier2/soc-recon/<stamp>/
```

The watchdog outlives the ssh session only while logind's `KillUserProcesses` stays unset.

## 3. The SIEM watches its own backup — [BOX]

After a verified backup, `tools/tier2-backup.sh` writes `deploy/soc-recon/state/tier2/verified`
on the box: `verified <epoch>`, replaced by rename. The manager sees it read-only through a
directory bind at `/srv/tier2`, because a single-file bind would keep the replaced inode.

Once a day the manager's logcollector runs `soc-recon-tier2-age.sh`, which prints one line:

| Output | Rule | Level | Means |
|---|---|---|---|
| `OK tier2=<d>d<hh>h` | 100320 | 3 | the newest verified backup is at most 7 days old |
| `STALE tier2=<d>d<hh>h` | 100321 | 10 | it is over 7 days old |
| `STALE tier2=none` | 100321 | 10 | no backup has verified since the marker was cleared |
| `ERROR <reason>` | 100321 | 10 | the marker cannot be trusted, or the probe failed or ran past 8 s |
| anything else | 100321 | 10 | every output that is not exactly the OK line |

A second probe watches the backup hold (F7). Once a day the logcollector runs
`soc-recon-tier2-hold.sh` under the alias `soc-recon tier2 hold`. It reads `/srv/tier2/HOLD`,
the marker the backup writes while it holds config installs, and prints one line:

| Output | Rule | Level | Means |
|---|---|---|---|
| `OK hold=none` | 100322 | 3 | no hold stands |
| `OK hold=0d00h` or `OK hold=0d01h` | 100322 | 3 | a hold at most one hour old, as during a backup |
| `STUCK hold=<d>d<hh>h` | 100323 | 10 | a hold is over one hour old |
| `ERROR <reason>` | 100323 | 10 | the marker is a link, not a regular file, unreadable or not one hold line, or the probe failed |
| anything else | 100323 | 10 | every output that is not exactly an OK line |

Clear a stuck hold with `bin/tier2-hold release` after the review in "The backup hold" above.
Rules 100322 and 100323 have not yet run in the engine. Their cases wait in
`tools/fixtures/tier2-hold/shapes.json` for a logtest run on the scratch manager.

Each probe reads its marker's own time, never its mtime, and writes nothing. The age probe's
record:

```bash
cd ~/talonsoclab/deploy/soc-recon
q='{"size":10,"sort":[{"timestamp":"desc"}],"_source":["timestamp","rule.id","full_log"],
  "query":{"bool":{"filter":[{"terms":{"rule.id":["100320","100321"]}},
  {"range":{"timestamp":{"gte":"now-8d"}}}]}}}'
bin/idx '/wazuh-alerts-*/_search' -d "$q" |
  jq -r '.hits.hits[]._source | "\(.timestamp) \(.rule.id) \(.full_log | split("\n") | last)"'
```

It runs at manager start, then every 24 h, so a backup brings the next document within a minute.

## 4. Restore — [MAC] and [BOX]

Restores stream too: decrypt on the Mac, pipe over ssh into a new volume on the box. Run this
from PHOENIX Stage 2 Path A, after Stage 1 has the repo and the images (`docker compose pull`):

```bash
cd ~/Projects/talonsoclab
tools/tier2-restore.sh <drive>/talonsoclab/tier2/soc-recon/<stamp>
```

It stops at the first failure, and checks before it writes anything:

1. **The seal:** the snapshot is copied to a private `$TMPDIR` dir on the Mac (its size plus
   512 MB free), seal files first.
   `VERIFIED.sig` must verify against `~/.config/talon/tier2-allowed-signers`, and `VERIFIED`
   must name this project, this stamp and the hashes of this `MANIFEST` and `INFO`.
2. **The snapshot:** `MANIFEST` matches, and the four archives decrypt and list.
3. **The box:** the same compose project, no containers, none of the four volumes, and the
   manager image present. Nothing is pulled.
4. **The restore:** each volume gets compose's labels plus a `tier2.restore` token label, is
   pinned by a stopped holder container, and is filled by the manager image's `tar`. A failed
   run that can still reach the box removes what it made.
5. **The record:** `state/tier2-restored` on the box, `restored <stamp> <token>`.

It never writes into an existing volume. Removing one destroys state, so it stays a deliberate
`docker volume rm` by hand.

Then, on the box, start the stack through the guard and check the init. On a rebuilt box,
load the four AppArmor profiles first: every service names one, and a service whose profile
is not in the kernel does not start
([`deploy/soc-recon/apparmor/README.md`](../../deploy/soc-recon/apparmor/README.md)).

```bash
cd ~/talonsoclab/deploy/soc-recon
sudo install -m 0644 apparmor/soc-recon-* /etc/apparmor.d/   # rebuilt box only
sudo apparmor_parser -r /etc/apparmor.d/soc-recon-*          # rebuilt box only
bin/tier2-start
docker compose logs wazuh.manager | grep '0-wazuh-init: exited'     # want exited 0
```

`bin/tier2-start` runs `docker compose up -d --force-recreate --pull never` only when all four
volumes carry the record's token. After a restore cut off from the box, it refuses and names the
half-filled volumes and their holders: `docker rm -f` the holders, `docker volume rm` the
volumes, then restore again. It also refuses while a backup hold stands, because the manager
would start without installing the checkout (§ 2, The backup hold). **Never start a restored
stack with plain `docker compose up`:** it adopts any volume with compose's labels, finished or
not.

Carry on with PHOENIX. The vulnerability dashboard stays empty until `vd` refetches.

### Why it looks the way it does

Encryption happens on the box with only the public key there, so the drive, the network and the
Mac's disk see only ciphertext. The marker means a restorable copy exists, so every run verifies
before moving it. gzip keeps `tar -tzf` as the check everywhere, and reading the volume,
not compressing it, is the bottleneck. Stamps are UTC `<YYYY-MM-DD>T<HHMMSS>Z`, so runs never
collide and sort in time order.

### Known gaps

- **Downtime.** A run stops the stack for 3 to 4 minutes. Agents buffer and resend.
- **One site.** The drive and the Mac protect against the box dying, not the house.
- **A probe that never runs raises nothing.** Only the missing daily 100320 shows it.
- **The marker** is as trustworthy as the login user, whose docker group is root on the box, and
  a `git clean -x` deletes it.
- **Root on the Mac** can read both keys, forge a seal and decrypt every archive. Accepted: root on
  the Mac can already use the backup's own SSH session to the box, whose login is root there
  through docker, so it reaches the live volumes anyway. Guard the Mac account.
- **The seal proves origin, not freshness.** The restore warns when `tier2-sealed.log` has no
  record of the seal or names a newer stamp.
- **Drive ownership.** With ownership off, any account on the Mac can delete a snapshot (the seal
  still catches a replaced one). The backup warns before the box stops anything; to turn it on,
  run `sudo diskutil enableOwnership /Volumes/<drive>`.
- **The hold** is a gitignored file, so `git clean -x` deletes it and the next start installs
  (the same clean deletes the certs, `.env` and `authd.pass`). It stops config-mount copies only:
  a single-file bind changed while it stands goes live on the next start. `bin/tier2-hold status`
  names each one before a release, but only by ctime: a change put back before the hold was
  written does not show.
- **A touch or chmod on a single-file bind** refuses every backup until its service restarts.
- **Only single-file binds are compared** for the indexer and dashboard.
- **One Mac run at a time.** SIGKILL leaves `~/.config/talon/tier2-backup.lock`; `rmdir` clears it.
- **Config file names** must not contain a tab, a newline or a backslash.
- **Manual runs.** The 7-day alert is the reminder.

## Acceptance

- [x] Refusals leave the stack untouched: missing, doubled or malformed recipient, a stopped
      service, a changed config-mount file, a replaced single-file bind, a changed compose
      definition, a moved or missing image tag, a second run holding the lock *(ISC-63, closed 2026-10-21)*
- [x] A run writes exactly four `.tar.gz.age` archives, no plaintext archive on any disk, and the
      stack comes back with `0-wazuh-init: exited 0`, also when the run is killed mid-archive,
      SIGKILL included; restart steps that keep failing are retried, reported, and left to the
      watchdog *(ISC-64)*
- [x] On the drive, every archive fails `tar -tzf` raw and passes `age -d | tar -tzf -`; a link
      on the way or a drive that goes away mid-run stops the run before it writes *(ISC-65)*
- [x] The restore test matches; a planted difference fails the run and leaves the marker, also
      one level down in `rules/custom/` *(ISC-66)*
- [x] The marker moves only after a verified run; the drive keeps three snapshots, the box one;
      only stamp directories holding a `MANIFEST` are pruned, and a failed delete exits 3 *(ISC-67)*
- [x] `tools/tier2-restore.sh` refuses a bad snapshot, a running stack or an existing volume,
      cleans up after an interrupted run, and a restore plus `bin/tier2-start` brings back the
      planted state with a clean init *(ISC-70; restore suite 57/57)*
- [x] `bin/tier2-start` refuses, and starts nothing, after a restore killed mid-stream: with no
      record, a stale record, its own token with a volume missing, a malformed record, or an
      unlabelled volume; a restore whose record cannot be written removes its volumes *(restore
      suite 57/57)*
- [x] 100320 on a fresh marker; 100321 level 10 on none, over 7 days, and every ERROR shape; a
      back-dated marker alerts within one probe interval *(ISC-68; live 2026-10-22)*
- [x] No age identity anywhere on the box or in the repo *(ISC-69)*
- [x] Installed by one force-recreate; the first real backup verifies; the first 100320 reaches
      the indexer *(ISC-71, 2026-10-22: first snapshot sealed and verified, first 100320 indexed)*
- [x] The backup hold (F7, ISC-170, 172 and 175): a normal run ends with no hold and a held run
      with one; under a hold a plain start, `restart`, a daemon restart and a reboot install
      nothing and the init exits 75, and the same start without it installs and exits 0; a
      backup, `bin/tier2-start` and `bin/tier2-hold release` refuse as stated *(closed
      2026-11-25: the scratch drills for ISC-170, 172 and 175 ran clean)*
