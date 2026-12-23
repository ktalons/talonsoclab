// *****************************************************************************
// *Title: manager-check.test*
// *Author: Kyle Versluis*
// *Description: Tests the manager check against a stub docker, and its rule.*
// *****************************************************************************

// *--- Imports ---*

import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
// MANAGER_CHECK points the suite at a mutated copy, to prove the cases catch each change.
const SCRIPT = process.env.MANAGER_CHECK ?? join(ROOT, "deploy/soc-recon/systemd/soc-recon-manager-check.sh");
const UNIT = readFileSync(join(ROOT, "deploy/soc-recon/systemd/soc-recon-manager-check.service"), "utf8");
const RULES = readFileSync(join(ROOT, "deploy/soc-recon/wazuh/custom-rules/local_reboot_check.xml"), "utf8");

const UP = "PID COMMAND\n10 /var/ossec/bin/wazuh-db\n11 /var/ossec/bin/wazuh-analysisd\n12 /var/ossec/bin/wazuh-remoted\n";
const EMPTY = "PID COMMAND\n1 s6-svscan\n";
const PARTIAL = "PID COMMAND\n10 /var/ossec/bin/wazuh-db\n";

const scratch = mkdtempSync(join(tmpdir(), "manager-check-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let counter = 0;

// *--- Helpers ---*

interface Box {
  /** One entry per `docker inspect` of the start: a start time, or "" for not running. The last repeats. */
  starts?: string[];
  /** One entry per `docker top`, or "FAIL". The last repeats. */
  tops: string[];
  /** What `docker top` reads once the container was restarted. */
  after?: string;
  hold?: "file" | "link" | "none" | "nodir";
  docker?: "active" | "stopped";
  psFails?: boolean;
}

/** Run the check on a stub box and report its last line, exit code and restarts. */
function check(box: Box) {
  const dir = join(scratch, String(counter++));
  const bin = join(dir, "bin");
  const tier2 = join(dir, "tier2");
  mkdirSync(bin, { recursive: true });
  if (box.hold !== "nodir") mkdirSync(tier2);
  if (box.hold === "file") writeFileSync(join(tier2, "HOLD"), "hold 1800000000\n");
  if (box.hold === "link") symlinkSync("/nowhere", join(tier2, "HOLD"));
  const put = (kind: string, list: string[]) => list.forEach((v, i) => writeFileSync(join(dir, `${kind}.${i + 1}`), v));
  const starts = box.starts ?? ["T1"];
  put("start", starts);
  put("top", box.tops);
  writeFileSync(join(dir, "after"), box.after ?? EMPTY);
  const stub = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\nD='${dir}'\n${body}`);
    chmodSync(join(bin, name), 0o755);
  };
  // next <kind> <count>: the file for this call, the last one when they run out.
  const next = `next() { n=$(cat "$D/$1.n" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$D/$1.n"; [ "$n" -le "$2" ] || n=$2; f="$D/$1.$n"; }\n`;
  stub("docker", `${next}case $1 in
ps) ${box.psFails ? "exit 1" : ""}
  next start ${starts.length}; [ -s "$f" ] && { cp "$f" "$D/now"; echo cafe; }; exit 0 ;;
inspect) case $3 in *srv/tier2*) echo "$D/tier2" ;; *) echo "cafe $(cat "$D/now")" ;; esac ;;
top) if [ -e "$D/restarts" ]; then cat "$D/after"; exit 0; fi
  next top ${box.tops.length}; if [ "$(cat "$f")" = FAIL ]; then exit 1; fi; cat "$f" ;;
restart) echo "$2" >>"$D/restarts" ;;
*) echo "unexpected docker $*" >&2; exit 9 ;;
esac\n`);
  stub("systemctl", box.docker === "stopped" ? "exit 3\n" : "exit 0\n");
  stub("sleep", `echo "$1" >>"$D/sleeps"\n`);
  stub("timeout", `shift 3\nexec "$@"\n`);
  const p = Bun.spawnSync(["/bin/dash", SCRIPT], {
    env: { MANAGER_CHECK_PATH: `${bin}:/usr/bin:/bin` },
  });
  const lines = (f: string) => (existsSync(join(dir, f)) ? readFileSync(join(dir, f), "utf8").trim().split("\n") : []);
  return { code: p.exitCode, out: p.stdout.toString().trim(), err: p.stderr.toString(), restarts: lines("restarts"), sleeps: lines("sleeps") };
}

// *--- Healthy ---*

describe("a manager that needs nothing", () => {
  test("daemons up: one grace period, no restart", () => {
    const r = check({ tops: [UP] });
    expect(r).toMatchObject({ code: 0, out: "manager daemons up, nothing done", restarts: [] });
    expect(r.sleeps).toEqual(["300"]);
  });

  test("missing in one look and back in the next is a config push, not a failure", () => {
    expect(check({ tops: [EMPTY, UP] })).toMatchObject({ code: 0, out: "manager daemons up, nothing done", restarts: [] });
  });

  test("a new start during the wait gets its own grace period and a clean count", () => {
    const r = check({ starts: ["T1", "T1", "T2", "T2", "T2"], tops: [EMPTY, EMPTY, UP] });
    expect(r).toMatchObject({ code: 0, restarts: [] });
    expect(r.sleeps.filter((s) => s === "300").length).toBe(2);
  });
});

// *--- Restart ---*

describe("a manager that came up empty", () => {
  for (const [name, list] of [["no daemon", EMPTY], ["some daemons", PARTIAL]] as const) {
    test(`${name} in two looks: one restart, and the line rule 100332 grades`, () => {
      const r = check({ tops: [list], after: UP });
      expect(r).toMatchObject({ code: 0, out: "manager daemons were down after a start, restarted", restarts: ["cafe"] });
    });
  }

  test("still down after the restart: exit 1, and never a second restart", () => {
    const r = check({ tops: [EMPTY], after: EMPTY });
    expect(r).toMatchObject({ code: 1, out: "", restarts: ["cafe"] });
    expect(r.err).toContain("still down after one restart");
  });
});

// *--- Hands off ---*

describe("never restarts", () => {
  for (const hold of ["file", "link"] as const) {
    test(`under a backup hold (${hold})`, () => {
      const r = check({ tops: [EMPTY], after: UP, hold });
      expect(r).toMatchObject({ code: 1, restarts: [] });
      expect(r.err).toContain("under a backup hold");
    });
  }

  test("when the hold's folder cannot be read", () => {
    const r = check({ tops: [EMPTY], after: UP, hold: "nodir" });
    expect(r).toMatchObject({ code: 1, restarts: [] });
    expect(r.err).toContain("cannot read the backup hold");
  });

  test("a container that is stopped", () => {
    const r = check({ starts: [""], tops: [EMPTY], after: UP });
    expect(r).toMatchObject({ code: 1, restarts: [] });
    expect(r.err).toContain("never settled");
  });

  test("when the process list cannot be read", () => {
    expect(check({ tops: ["FAIL"], after: UP })).toMatchObject({ code: 1, restarts: [] });
  });

  test("when docker does not answer", () => {
    expect(check({ tops: [EMPTY], after: UP, psFails: true })).toMatchObject({ code: 1, restarts: [] });
  });

  test("when the docker service is stopped", () => {
    expect(check({ tops: [EMPTY], after: UP, docker: "stopped" })).toMatchObject({ code: 1, restarts: [] });
  });
});

// *--- Unit and rule ---*

describe("the unit and the rule", () => {
  test("the unit runs on every Docker start and unsets every override the script reads", () => {
    expect(UNIT).toMatch(/^WantedBy=docker\.service$/m);
    expect(UNIT).toMatch(/^After=docker\.service$/m);
    const read = [...new Set(readFileSync(SCRIPT, "utf8").match(/MANAGER_CHECK_[A-Z]+/g))].sort();
    const unset = UNIT.match(/^UnsetEnvironment=(.*)$/m)![1].split(" ").sort();
    expect(unset).toEqual(read);
  });

  test("rule 100332 takes the restart line and not the healthy one", () => {
    const body = RULES.match(/<rule id="100332" level="7">([\s\S]*?)<\/rule>/)![1];
    const re = new RegExp(body.match(/<regex type="pcre2">(.*)<\/regex>/)![1]);
    expect(re.test(check({ tops: [EMPTY], after: UP }).out)).toBe(true);
    expect(re.test(check({ tops: [UP] }).out)).toBe(false);
  });
});
