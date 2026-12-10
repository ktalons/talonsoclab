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

// A real `diskutil info` excerpt, as this Mac printed it for MacbookXD on 2026-12-09.
const INFO = (owners: string) => `   Volume Name:               MacbookXD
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
    for (const info of [null, "   Volume Name:               MacbookXD", INFO("Maybe")]) {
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
