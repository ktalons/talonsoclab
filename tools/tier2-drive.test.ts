// *****************************************************************************
// *Title: tier2-drive.test*
// *Author: Kyle Versluis*
// *Description: The Mac backup warns when the drive has ownership off.*
// *****************************************************************************

// *--- Imports ---*

import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
const BACKUP = readFileSync(resolve(ROOT, "tools/tier2-backup.sh"), "utf8");

// *--- Helper Functions ---*

function findBash(): string {
  for (const b of ["/opt/homebrew/bin/bash", "/usr/local/bin/bash", Bun.which("bash") ?? ""]) {
    if (!b || !existsSync(b)) continue;
    const v = Bun.spawnSync([b, "-c", "echo ${BASH_VERSINFO[0]}"]).stdout.toString().trim();
    if (Number(v) >= 4) return b;
  }
  throw new Error("no bash 4 or newer on this machine");
}
const BASH = findBash();

/** One function's text from a script: its "name() {" line to the next "}" at column 0. */
function fn(script: string, name: string): string {
  const m = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "m").exec(script);
  if (!m) throw new Error(`no function ${name}`);
  return m[0];
}

/** The preflight's ownership case, run with diskutil stubbed to print `info` (or to fail). */
function preflight(info: string | null): { out: string; code: number } {
  const stub = info === null ? "diskutil() { return 1; }" : `diskutil() { printf '%s\\n' "$INFO"; }`;
  const start = BACKUP.indexOf('case $(owners_state "$VOLUME") in');
  const end = BACKUP.indexOf("esac", start) + 4;
  if (start < 0) throw new Error("the preflight does not call owners_state");
  const script = [stub, 'say() { printf "%s\\n" "$*" >&2; }', 'die() { echo DIED; exit 1; }', fn(BACKUP, "owners_state"), "VOLUME=/Volumes/Drive", BACKUP.slice(start, end), "echo REACHED"].join("\n");
  const r = Bun.spawnSync([BASH, "-c", script], { env: { PATH: "/usr/bin:/bin", INFO: info ?? "" } });
  return { out: r.stdout.toString() + r.stderr.toString(), code: r.exitCode };
}

// A real `diskutil info` excerpt, as this Mac printed it for the backup drive on 2026-12-09, the name replaced.
const INFO = (owners: string) => `   Volume Name:               BackupDrive
   Mounted:                   Yes
   Owners:                    ${owners}
   Encrypted:                 No`;

// *--- Tests ---*

// Known gap in runbook 09 (Kyle, 2026-12-09): ownership was a line to check by hand.
describe("tier2-backup.sh: drive ownership", () => {
  test("ownership on: no warning, and the run goes on", () => {
    const r = preflight(INFO("Enabled"));
    expect(r.out).toBe("REACHED\n");
  });

  test("ownership off: a warning that names the fix, and the run goes on", () => {
    const r = preflight(INFO("Disabled"));
    expect(r.out).toContain("WARN: /Volumes/Drive has ownership off");
    expect(r.out).toContain("sudo diskutil enableOwnership /Volumes/Drive");
    expect(r.out).toContain("REACHED");
    expect(r.out).not.toContain("DIED");
  });

  test("diskutil fails or prints no Owners line: said as unknown, never as on", () => {
    for (const info of [null, "   Volume Name:               BackupDrive", INFO("Maybe")]) {
      const r = preflight(info);
      expect(r.out).toContain("WARN: cannot read whether /Volumes/Drive has ownership on");
      expect(r.out).toContain("REACHED");
    }
  });

  test("a volume name holding the word Owners does not answer for the field", () => {
    const r = preflight("   Volume Name:               Owners: Enabled\n   Owners:                    Disabled");
    expect(r.out).toContain("has ownership off");
  });

  test("the check runs after the drive is found and before the box stops anything", () => {
    const at = (s: string) => {
      const i = BACKUP.indexOf(s);
      if (i < 0) throw new Error(`not found: ${s}`);
      return i;
    };
    const check = at('case $(owners_state "$VOLUME") in');
    expect(at('on_drive "$VOLUME/talonsoclab" "$DEST"')).toBeLessThan(check);
    expect(check).toBeLessThan(at("running tier2-snapshot on"));
  });
});

// The drive's name is this Mac's own detail (Kyle, 2026-12-12): no tracked file carries it.
describe("tier2-backup.sh: where the drive's mount point comes from", () => {
  /** The script's two volume lines and its preflight check, run with `env` and nothing else. */
  function volume(env: Record<string, string>): { out: string; code: number } {
    const line = (prefix: string) => {
      const l = BACKUP.split("\n").find((x) => x.startsWith(prefix));
      if (!l) throw new Error(`no line starting ${prefix}`);
      return l;
    };
    const start = BACKUP.indexOf("case $VOLUME in");
    const end = BACKUP.indexOf("esac", start) + 4;
    if (start < 0) throw new Error("the preflight does not check VOLUME");
    const script = ['die() { printf "DIED %s\\n" "$*"; exit 1; }', line("VOLFILE="), line("VOLUME="), BACKUP.slice(start, end), 'printf "VOLUME=%s\\n" "$VOLUME"'].join("\n");
    const r = Bun.spawnSync([BASH, "-c", script], { env: { PATH: "/usr/bin:/bin", HOME: "/nonexistent", ...env } });
    return { out: r.stdout.toString() + r.stderr.toString(), code: r.exitCode };
  }
  const tmp = (text: string) => {
    const p = `${process.env.TMPDIR ?? "/tmp"}/tier2-volume-${process.pid}-${Math.random().toString(36).slice(2)}`;
    Bun.spawnSync(["/bin/sh", "-c", 'printf "%s" "$1" > "$2"', "sh", text, p]);
    return p;
  };

  test("TIER2_VOLUME wins over the volume file", () => {
    const r = volume({ TIER2_VOLUME: "/Volumes/FromEnv", TIER2_VOLFILE: tmp("/Volumes/FromFile\n") });
    expect(r.out).toBe("VOLUME=/Volumes/FromEnv\n");
  });

  test("with no TIER2_VOLUME, the first line of the volume file names the drive", () => {
    const r = volume({ TIER2_VOLFILE: tmp("/Volumes/FromFile\n/Volumes/SecondLine\n") });
    expect(r.out).toBe("VOLUME=/Volumes/FromFile\n");
  });

  test("with neither, or a path that is not absolute, the run stops and names the file", () => {
    for (const env of [{}, { TIER2_VOLFILE: tmp("") }, { TIER2_VOLFILE: tmp("relative/path\n") }, { TIER2_VOLUME: "Drive" }]) {
      const r = volume(env);
      expect(r.code).toBe(1);
      expect(r.out).toContain("DIED no backup drive named");
      expect(r.out).toContain("tier2-volume");
      expect(r.out).not.toContain("VOLUME=");
    }
  });

  test("the check runs before anything reaches the box", () => {
    const check = BACKUP.indexOf("case $VOLUME in");
    expect(check).toBeGreaterThan(0);
    expect(check).toBeLessThan(BACKUP.indexOf('ssh -o BatchMode=yes "$BOX"'));
  });

  test("neither the script nor runbook 09 names a real volume", () => {
    const runbook = readFileSync(resolve(ROOT, "phase-a-foundation/runbooks/09-tier2-backups.md"), "utf8");
    for (const text of [BACKUP, runbook]) expect(text).not.toMatch(/\/Volumes\/[A-Za-z0-9]/);
  });
});
