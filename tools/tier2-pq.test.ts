// *****************************************************************************
// *Title: tier2-pq.test*
// *Author: Kyle Versluis*
// *Description: Tier 2 archives are encrypted to a post-quantum key only.*
// *****************************************************************************

// *--- Imports ---*

import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
const SNAPSHOT = readFileSync(resolve(ROOT, "deploy/soc-recon/bin/tier2-snapshot"), "utf8");
const BACKUP = readFileSync(resolve(ROOT, "tools/tier2-backup.sh"), "utf8");
const EXAMPLE = readFileSync(resolve(ROOT, "deploy/soc-recon/tier2.recipient.example"), "utf8");
const RUNBOOK = readFileSync(resolve(ROOT, "phase-a-foundation/runbooks/09-tier2-backups.md"), "utf8");
const ZSH = Bun.which("zsh");
const KEYS = readFileSync(resolve(ROOT, "tools/fixtures/tier2-pq/recipients.txt"), "utf8")
  .split("\n")
  .filter((l) => l.startsWith("age1"));
const PQ = KEYS[0];
const CLASSIC = KEYS[1];
const AGE = Bun.which("age");
const KEYGEN = Bun.which("age-keygen");

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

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

/** One assignment line from a script, such as RECIPIENT_RE=... */
function line(script: string, name: string): string {
  const m = new RegExp(`^${name}=.*$`, "m").exec(script);
  if (!m) throw new Error(`no ${name}=`);
  return m[0];
}

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), "tier2-pq-"));
  made.push(d);
  return d;
}

/** Runs the snapshot's recipient_ok on one key; true when it accepts it. */
function accepts(key: string): boolean {
  const script = ["export LC_ALL=C", line(SNAPSHOT, "RECIPIENT_RE"), line(SNAPSHOT, "RECIPIENT_LEN"), fn(SNAPSHOT, "recipient_ok"), 'recipient_ok "$1"'].join("\n");
  return Bun.spawnSync([BASH, "-c", script, "sh", key]).exitCode === 0;
}

/** Runs the snapshot's load_recipient on a recipient file: exit code, what it said, and keys. */
function load(path: string): { code: number; said: string; keys: string } {
  const script = [
    "export LC_ALL=C",
    line(SNAPSHOT, "RECIPIENT_RE"),
    line(SNAPSHOT, "RECIPIENT_LEN"),
    'die() { printf "%s\\n" "$*" >&2; exit 1; }',
    fn(SNAPSHOT, "recipient_ok"),
    fn(SNAPSHOT, "load_recipient"),
    'RECIPIENT=$1',
    'load_recipient; printf "%s" "$keys"',
  ].join("\n");
  const r = Bun.spawnSync([BASH, "-c", script, "sh", path]);
  return { code: r.exitCode, said: r.stderr.toString(), keys: r.stdout.toString() };
}

/** A recipient file with this text. */
function recipientFile(text: string): string {
  const p = join(scratch(), "tier2.recipient");
  writeFileSync(p, text);
  return p;
}

/** Runs the backup's box_key_ok; true when it accepts the box's recipient. */
function boxKeyOk(rcpt: string, pub: string): boolean {
  const script = [fn(BACKUP, "box_key_ok"), 'box_key_ok "$1" "$2"'].join("\n");
  return Bun.spawnSync([BASH, "-c", script, "sh", rcpt, pub], { env: { PATH: "/usr/bin:/bin" } }).exitCode === 0;
}

/** Runs the backup's pq_only on a file; true when it passes it. */
function pqOnly(path: string): boolean {
  const script = [fn(BACKUP, "pq_only"), 'pq_only "$1"'].join("\n");
  return Bun.spawnSync([BASH, "-c", script, "sh", path], { env: { PATH: "/usr/bin:/bin" } }).exitCode === 0;
}

const FOOTER = `--- ${"A".repeat(43)}`;

/** A file holding an age header with these stanza lines, then binary payload. */
function header(stanzas: string[], opts: { version?: string; footer?: string | null } = {}): string {
  const p = join(scratch(), "h.age");
  const end = opts.footer === null ? [] : [opts.footer ?? FOOTER];
  const body = [opts.version ?? "age-encryption.org/v1", ...stanzas, ...end].join("\n") + "\n";
  writeFileSync(p, Buffer.concat([Buffer.from(body), Buffer.from([0, 255, 10, 45, 62, 32, 0])]));
  return p;
}

/** The text between two section markers of a script, the first included. */
function section(script: string, from: string, to: string): string {
  const a = script.indexOf(from);
  const b = script.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error(`no section ${from}`);
  return script.slice(a, b);
}

/**
 * Runs the backup's Seal section on a folder holding one archive, a MANIFEST
 * naming it, an INFO and the pin of both, with the drive check and the signer
 * stubbed. Its exit code and whether either seal file exists afterwards.
 */
function seal(archive: string): { code: number; sealedFiles: boolean } {
  const part = scratch();
  writeFileSync(join(part, "x.tar.gz.age"), readFileSync(archive));
  writeFileSync(join(part, "INFO"), "info\n");
  writeFileSync(join(part, "MANIFEST"), run(["shasum", "-a", "256", "x.tar.gz.age"], "", part));
  const pin = run(["shasum", "-a", "256", "MANIFEST", "INFO"], "", part).trimEnd();
  const script = [
    "set -u -o pipefail",
    'die() { printf "%s\\n" "$*" >&2; exit 1; }',
    'say() { :; }',
    "on_drive() { :; }",
    "sign() { echo sig; }",
    "sealed() { :; }",
    fn(BACKUP, "pq_only"),
    'part=$1; pin=$2; want=x.tar.gz.age; project=p; stamp=s; dirs=("$part")',
    section(BACKUP, "# *--- Seal ---*", "# *--- Mark ---*"),
  ].join("\n");
  const r = Bun.spawnSync([BASH, "-c", script, "sh", part, pin]);
  return { code: r.exitCode, sealedFiles: existsSync(join(part, "VERIFIED")) || existsSync(join(part, "VERIFIED.sig")) };
}

/** The runbook's key-move block, run by zsh in this folder in place of ~/.config/talon. */
function move(dir: string, prelude = ""): { code: number; out: string } {
  const m = /### Moving a classic key[\s\S]*?```bash\n([\s\S]*?)```/.exec(RUNBOOK);
  if (!m) throw new Error("no key-move block in runbook 09");
  const block = m[1].replace("cd ~/.config/talon && (", 'cd "$1" && (');
  if (block === m[1]) throw new Error("the key-move block no longer starts in ~/.config/talon");
  const r = Bun.spawnSync([ZSH!, "-f", "-c", prelude + block, "zsh", dir]);
  return { code: r.exitCode, out: r.stdout.toString() + r.stderr.toString() };
}

/** Runs a command with stdin; its stdout, failing the test on a non-zero exit. */
function run(cmd: string[], stdin = "", cwd?: string): string {
  const r = Bun.spawnSync(cmd, { stdin: Buffer.from(stdin), cwd });
  if (r.exitCode !== 0) throw new Error(`${cmd.join(" ")}: ${r.stderr.toString()}`);
  return r.stdout.toString();
}

// *--- Tests ---*

describe("the tools these tests need", () => {
  test("age and age-keygen 1.4.0 or later, and zsh, are installed (the real-age cases skip without them)", () => {
    expect(AGE).toBeTruthy();
    expect(KEYGEN).toBeTruthy();
    expect(ZSH).toBeTruthy();
    const v = run([AGE!, "--version"]).trim();
    const [maj, min] = v.replace(/^v/, "").split(".").map(Number);
    expect(maj > 1 || (maj === 1 && min >= 4)).toBe(true);
  });
});

describe("the fixtures", () => {
  test("hold one post-quantum key and one classic key of the expected shapes", () => {
    expect(PQ.startsWith("age1pq1")).toBe(true);
    expect(PQ.length).toBe(1959);
    expect(CLASSIC.startsWith("age1") && !CLASSIC.startsWith("age1pq1")).toBe(true);
    expect(CLASSIC.length).toBe(62);
  });
});

describe("tier2-snapshot: recipient_ok", () => {
  test("accepts a post-quantum key", () => {
    expect(accepts(PQ)).toBe(true);
  });

  test("refuses a classic X25519 key", () => {
    expect(accepts(CLASSIC)).toBe(false);
  });

  test("refuses a post-quantum key one character short or long", () => {
    expect(accepts(PQ.slice(0, -1))).toBe(false);
    expect(accepts(PQ + "q")).toBe(false);
  });

  test("refuses characters outside Bech32, upper case, and a second line", () => {
    expect(accepts(PQ.slice(0, -1) + "b")).toBe(false);
    expect(accepts(PQ.toUpperCase())).toBe(false);
    expect(accepts(`${PQ}\n${PQ}`)).toBe(false);
    expect(accepts(` ${PQ.slice(1)}`)).toBe(false);
    expect(accepts("")).toBe(false);
  });
});

describe("tier2-snapshot: load_recipient", () => {
  test.skipIf(!AGE)("loads a post-quantum key, with comments and blank lines around it", () => {
    const r = load(recipientFile(`# a comment\n\n${PQ}\n`));
    expect(r.code).toBe(0);
    expect(r.keys).toBe(PQ);
  });

  test("refuses a classic key, naming the post-quantum rule", () => {
    const r = load(recipientFile(`${CLASSIC}\n`));
    expect(r.code).toBe(1);
    expect(r.said).toContain("age1pq1 post-quantum public key");
  });

  test("refuses two keys, no key, a missing file and a link", () => {
    expect(load(recipientFile(`${PQ}\n${PQ}\n`)).said).toContain("exactly one key");
    expect(load(recipientFile("# only a comment\n")).said).toContain("has no key");
    expect(load(join(scratch(), "absent")).said).toContain("is missing");
    const d = scratch();
    writeFileSync(join(d, "real"), `${PQ}\n`);
    symlinkSync(join(d, "real"), join(d, "tier2.recipient"));
    expect(load(join(d, "tier2.recipient")).said).toContain("is missing");
  });

  test.skipIf(!AGE)("refuses a key of the right shape whose checksum age rejects", () => {
    const flipped = PQ.slice(0, -2) + (PQ.at(-2) === "q" ? "p" : "q") + PQ.at(-1);
    expect(accepts(flipped)).toBe(true);
    const r = load(recipientFile(`${flipped}\n`));
    expect(r.code).toBe(1);
    expect(r.said).toContain("no key this age can encrypt to");
  });

  test("runs before anything stops, and every archive is encrypted to the value it checked", () => {
    const call = SNAPSHOT.indexOf("\nload_recipient\n");
    expect(call).toBeGreaterThan(SNAPSHOT.indexOf("# *--- Preflight ---*"));
    expect(SNAPSHOT.indexOf("docker compose stop")).toBeGreaterThan(call);
    expect(SNAPSHOT).toContain('age -r "$keys" >"$f"');
    expect(SNAPSHOT).not.toMatch(/age -R /);
  });
});

describe("tier2-backup.sh: box_key_ok", () => {
  test("accepts the box's post-quantum key when the identity holds it", () => {
    expect(boxKeyOk(PQ, PQ)).toBe(true);
    expect(boxKeyOk(PQ, `${PQ}\n${CLASSIC}`)).toBe(true);
    expect(boxKeyOk(PQ, `${CLASSIC}\n${PQ}`)).toBe(true);
  });

  test("refuses a classic key even when the identity holds it", () => {
    expect(boxKeyOk(CLASSIC, `${PQ}\n${CLASSIC}`)).toBe(false);
  });

  test("refuses a recipient of two lines, though one line matches", () => {
    expect(boxKeyOk(`${PQ}\n${CLASSIC}`, `${PQ}\n${CLASSIC}`)).toBe(false);
    expect(boxKeyOk(`${PQ}\n${PQ}`, PQ)).toBe(false);
  });

  test("refuses an empty recipient, a key the identity lacks, and a prefix of a key", () => {
    expect(boxKeyOk("", PQ)).toBe(false);
    expect(boxKeyOk(PQ, CLASSIC)).toBe(false);
    expect(boxKeyOk(PQ.slice(0, 100), PQ)).toBe(false);
  });

  test("is what the preflight calls", () => {
    expect(BACKUP).toContain('box_key_ok "$rcpt" "$pub" ||');
  });
});

describe("tier2-backup.sh: pq_only", () => {
  test("passes exactly one mlkem768x25519 stanza", () => {
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v"]))).toBe(true);
  });

  test("refuses a classic X25519 stanza", () => {
    expect(pqOnly(header(["-> X25519 AAAA", "Zm9v"]))).toBe(false);
  });

  test("refuses a second stanza of either kind", () => {
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v", "-> X25519 BBBB", "YmFy"]))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v", "-> mlkem768x25519 BBBB", "YmFy"]))).toBe(false);
  });

  test("refuses no stanza, another format, and a header with no end", () => {
    expect(pqOnly(header([]))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA"], { version: "age-encryption.org/v2" }))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", ...Array(80).fill("Zm9v")], { footer: null }))).toBe(false);
  });

  test("refuses a footer that is not age's: no space, or a MAC of the wrong length", () => {
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v"], { footer: "---invalid" }))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v"], { footer: `--- ${"A".repeat(42)}` }))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", "Zm9v"], { footer: "---" }))).toBe(false);
  });

  test("refuses a header whose footer comes past line 64", () => {
    // Line 1 is the version and line 2 the stanza, so 63 body lines put the footer on line 66.
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", ...Array(63).fill("Zm9v")]))).toBe(false);
    expect(pqOnly(header(["-> mlkem768x25519 AAAA", ...Array(61).fill("Zm9v")]))).toBe(true);
  });

  test("refuses a header line longer than the 8 KB it reads", () => {
    expect(pqOnly(header([`-> mlkem768x25519 ${"A".repeat(9000)}`]))).toBe(false);
  });

  test("refuses a file that is not age at all, and an empty one", () => {
    const d = scratch();
    writeFileSync(join(d, "plain"), "hello\n");
    writeFileSync(join(d, "empty"), "");
    expect(pqOnly(join(d, "plain"))).toBe(false);
    expect(pqOnly(join(d, "empty"))).toBe(false);
  });

  test.skipIf(!AGE)("passes what age writes to the post-quantum key and refuses what it writes to the classic one", () => {
    const d = scratch();
    for (const [name, key] of [["pq", PQ], ["classic", CLASSIC]] as const) {
      run([AGE!, "-r", key, "-o", join(d, `${name}.age`)], "tier2\n");
    }
    expect(pqOnly(join(d, "pq.age"))).toBe(true);
    expect(pqOnly(join(d, "classic.age"))).toBe(false);
  });

  test("runs on every archive in the verify loop, before the decrypt test", () => {
    const verify = section(BACKUP, "# *--- Verify ---*", "# *--- Restore test ---*");
    const call = verify.indexOf('pq_only "$part/$f" || die "$f is not encrypted to exactly one post-quantum recipient"');
    expect(call).toBeGreaterThan(verify.indexOf("for f in $want; do"));
    expect(verify.indexOf("age -d -i")).toBeGreaterThan(call);
  });
});

describe("tier2-backup.sh: the Seal section, run", () => {
  test.skipIf(!AGE)("seals a post-quantum archive", () => {
    const d = scratch();
    run([AGE!, "-r", PQ, "-o", join(d, "a.age")], "tier2\n");
    const r = seal(join(d, "a.age"));
    expect(r.code).toBe(0);
    expect(r.sealedFiles).toBe(true);
  });

  test.skipIf(!AGE)("refuses a classic archive that matches its MANIFEST and pin, and writes no seal file", () => {
    const d = scratch();
    run([AGE!, "-r", CLASSIC, "-o", join(d, "a.age")], "tier2\n");
    const r = seal(join(d, "a.age"));
    expect(r.code).toBe(1);
    expect(r.sealedFiles).toBe(false);
  });
});

describe("runbook 09: the key-move block, run by zsh", () => {
  const classicIdentity = (d: string) => {
    run([KEYGEN!, "-pq=false", "-o", join(d, "tier2-identity.txt")]);
    return { old: run([KEYGEN!, "-y", join(d, "tier2-identity.txt")]).trim(), bytes: readFileSync(join(d, "tier2-identity.txt")) };
  };

  test.skipIf(!AGE || !KEYGEN || !ZSH)("moves one classic key: new key first, old kept, mode 600, nothing else left", () => {
    const d = scratch();
    const { old } = classicIdentity(d);
    run([AGE!, "-r", old, "-o", join(d, "old.age")], "old\n");
    const r = move(d);
    expect(r.out).toContain("MOVED");
    expect(r.code).toBe(0);
    const keys = run([KEYGEN!, "-y", join(d, "tier2-identity.txt")]).trimEnd().split("\n");
    expect(keys.length).toBe(2);
    expect(keys[0].startsWith("age1pq1")).toBe(true);
    expect(keys[1]).toBe(old);
    expect(statSync(join(d, "tier2-identity.txt")).mode & 0o777).toBe(0o600);
    expect(readdirSync(d).sort()).toEqual(["old.age", "tier2-identity.txt"]);
    expect(run([AGE!, "-d", "-i", join(d, "tier2-identity.txt"), join(d, "old.age")])).toBe("old\n");
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("refuses a second run, leaving the two-key identity as it was", () => {
    const d = scratch();
    classicIdentity(d);
    expect(move(d).code).toBe(0);
    const before = readFileSync(join(d, "tier2-identity.txt"));
    const r = move(d);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain("not one classic key");
    expect(readFileSync(join(d, "tier2-identity.txt")).equals(before)).toBe(true);
    expect(readdirSync(d)).toEqual(["tier2-identity.txt"]);
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("refuses while a new key's file is left from an earlier try, touching nothing", () => {
    const d = scratch();
    const { bytes } = classicIdentity(d);
    writeFileSync(join(d, "tier2-identity-pq.txt"), "left\n");
    const r = move(d);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain("left from an earlier try");
    expect(readFileSync(join(d, "tier2-identity.txt")).equals(bytes)).toBe(true);
    expect(readFileSync(join(d, "tier2-identity-pq.txt"), "utf8")).toBe("left\n");
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("on a failure after the new key exists, leaves the identity as it was and removes the new key", () => {
    const d = scratch();
    const { bytes } = classicIdentity(d);
    const r = move(d, "mktemp() { return 1; }\n");
    expect(r.code).not.toBe(0);
    expect(readFileSync(join(d, "tier2-identity.txt")).equals(bytes)).toBe(true);
    expect(readdirSync(d)).toEqual(["tier2-identity.txt"]);
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("refuses a merged file missing the old key, before it replaces the identity", () => {
    const d = scratch();
    const { bytes } = classicIdentity(d);
    // A short write: the temporary file gets the new key only, as on a full disk.
    const r = move(d, 'cat() { command cat "$1"; }\n');
    expect(r.code).not.toBe(0);
    expect(r.out).not.toContain("MOVED");
    expect(readFileSync(join(d, "tier2-identity.txt")).equals(bytes)).toBe(true);
    expect(readdirSync(d)).toEqual(["tier2-identity.txt"]);
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("fails with no identity and leaves no key behind", () => {
    const d = scratch();
    expect(move(d).code).not.toBe(0);
    expect(readdirSync(d)).toEqual([]);
  });
});

describe("the re-key: one identity holding the new key and the old one", () => {
  test.skipIf(!AGE || !KEYGEN)("prints both public keys, passes the box check for the new one, and opens old and new archives", () => {
    const d = scratch();
    run([KEYGEN!, "-pq", "-o", join(d, "pq.txt")]);
    run([KEYGEN!, "-pq=false", "-o", join(d, "old.txt")]);
    const id = join(d, "identity.txt");
    writeFileSync(id, readFileSync(join(d, "pq.txt"), "utf8") + readFileSync(join(d, "old.txt"), "utf8"));
    const newKey = run([KEYGEN!, "-y", join(d, "pq.txt")]).trim();
    const oldKey = run([KEYGEN!, "-y", join(d, "old.txt")]).trim();
    const pub = run([KEYGEN!, "-y", id]).trimEnd();
    expect(pub.split("\n").sort()).toEqual([newKey, oldKey].sort());
    expect(boxKeyOk(newKey, pub)).toBe(true);
    expect(boxKeyOk(oldKey, pub)).toBe(false);
    run([AGE!, "-r", newKey, "-o", join(d, "new.age")], "new\n");
    run([AGE!, "-r", oldKey, "-o", join(d, "old.age")], "old\n");
    expect(pqOnly(join(d, "new.age"))).toBe(true);
    expect(run([AGE!, "-d", "-i", id, join(d, "new.age")])).toBe("new\n");
    expect(run([AGE!, "-d", "-i", id, join(d, "old.age")])).toBe("old\n");
  });
});

describe("tier2.recipient.example", () => {
  test("shows a post-quantum placeholder and says a classic key is refused", () => {
    expect(EXAMPLE).toContain("age1pq1<recipient>");
    expect(EXAMPLE).toContain("classic age1 key is refused");
  });
});

/** The nth bash fence after a heading in runbook 09, the heading found by its start. */
function fence(heading: string, nth = 0): string {
  const at = RUNBOOK.indexOf(heading);
  if (at < 0) throw new Error(`no heading ${heading} in runbook 09`);
  const all = [...RUNBOOK.slice(at).matchAll(/```bash\n([\s\S]*?)```/g)];
  if (!all[nth]) throw new Error(`no fence ${nth} after ${heading}`);
  return all[nth][1];
}

/** A fresh identity of one post-quantum and one classic key; its path and both public keys. */
function mixedIdentity(d: string): { id: string; pq: string; classic: string } {
  run([KEYGEN!, "-pq", "-o", join(d, "pq.txt")]);
  run([KEYGEN!, "-pq=false", "-o", join(d, "classic.txt")]);
  const id = join(d, "identity.txt");
  writeFileSync(id, readFileSync(join(d, "pq.txt"), "utf8") + readFileSync(join(d, "classic.txt"), "utf8"));
  rmSync(join(d, "pq.txt"));
  rmSync(join(d, "classic.txt"));
  const [pq, classic] = run([KEYGEN!, "-y", id]).trimEnd().split("\n");
  return { id, pq, classic };
}

describe("runbook 09: the setup block, run by zsh", () => {
  const setup = () => fence("## 1. Setup");

  test.skipIf(!KEYGEN || !ZSH)("makes one post-quantum key, mode 600, and prints it", () => {
    const home = scratch();
    const r = Bun.spawnSync([ZSH!, "-f", "-c", setup()], { env: { ...process.env, HOME: home } });
    expect(r.exitCode).toBe(0);
    const id = join(home, ".config/talon/tier2-identity.txt");
    expect(statSync(id).mode & 0o777).toBe(0o600);
    expect(r.stdout.toString().trim()).toBe(run([KEYGEN!, "-y", id]).trim());
    expect(r.stdout.toString().startsWith("age1pq1")).toBe(true);
  });

  test.skipIf(!KEYGEN || !ZSH)("stops on a Mac that already has an identity, printing no key and changing nothing", () => {
    const home = scratch();
    const id = join(home, ".config/talon/tier2-identity.txt");
    Bun.spawnSync(["mkdir", "-p", join(home, ".config/talon")]);
    run([KEYGEN!, "-pq=false", "-o", id]);
    const before = readFileSync(id);
    const r = Bun.spawnSync([ZSH!, "-f", "-c", setup()], { env: { ...process.env, HOME: home } });
    expect(r.exitCode).not.toBe(0);
    expect(r.stdout.toString()).not.toContain("age1");
    expect(readFileSync(id).equals(before)).toBe(true);
  });
});

describe("runbook 09: the box's half of the recipient push, run by bash", () => {
  /** The single-quoted script the Mac sends to the box, run in a scratch deploy folder. */
  function push(dir: string, input: string): { code: number; out: string } {
    const m = /ssh soc-host '([\s\S]*?)'\n/.exec(fence("### The recipient"));
    if (!m) throw new Error("no box script in the recipient block");
    const script = m[1].replace("cd talonsoclab/deploy/soc-recon", 'cd "$1"');
    if (script === m[1]) throw new Error("the box script no longer starts in the deploy folder");
    const r = Bun.spawnSync([BASH, "-c", script, "sh", dir], { stdin: Buffer.from(input) });
    return { code: r.exitCode, out: r.stdout.toString() };
  }

  test("writes one post-quantum key in place of the old file, leaving nothing else", () => {
    const d = scratch();
    writeFileSync(join(d, "tier2.recipient"), "old\n");
    const r = push(d, PQ + "\n");
    expect(r.out.trim()).toBe("WRITTEN");
    expect(r.code).toBe(0);
    expect(readFileSync(join(d, "tier2.recipient"), "utf8")).toBe(PQ + "\n");
    expect(readdirSync(d)).toEqual(["tier2.recipient"]);
  });

  for (const [name, input] of [
    ["nothing", ""],
    ["a classic key", CLASSIC + "\n"],
    ["two keys", PQ + "\n" + PQ + "\n"],
    ["a key one character short", PQ.slice(0, -1) + "\n"],
  ] as const) {
    test(`refuses ${name}, exits non-zero, and keeps the old file`, () => {
      const d = scratch();
      writeFileSync(join(d, "tier2.recipient"), "old\n");
      const r = push(d, input);
      expect(r.code).not.toBe(0);
      expect(r.out).not.toContain("WRITTEN");
      expect(readFileSync(join(d, "tier2.recipient"), "utf8")).toBe("old\n");
      expect(readdirSync(d)).toEqual(["tier2.recipient"]);
    });
  }

  test("refuses when tier2.recipient is a folder or a link, writing nothing into or through it", () => {
    for (const make of ["dir", "link"] as const) {
      const d = scratch();
      const target = join(d, "elsewhere");
      if (make === "dir") Bun.spawnSync(["mkdir", join(d, "tier2.recipient")]);
      else { writeFileSync(target, "old\n"); symlinkSync(target, join(d, "tier2.recipient")); }
      const r = push(d, PQ + "\n");
      expect(r.code).not.toBe(0);
      expect(r.out).not.toContain("WRITTEN");
      if (make === "dir") expect(readdirSync(join(d, "tier2.recipient"))).toEqual([]);
      else expect(readFileSync(target, "utf8")).toBe("old\n");
      expect(readdirSync(d).filter((f) => f.startsWith("tier2.recipient.")).length).toBe(0);
    }
  });
});

describe("runbook 09: the old-key retirement check, run by zsh", () => {
  const check = () => fence("### Moving a classic key", 1);

  /** A drive with one snapshot per recipient given; each holds one archive and its MANIFEST. */
  function drive(recipients: string[]): string {
    const vol = scratch();
    recipients.forEach((r, i) => {
      const snap = join(vol, "talonsoclab/tier2/soc-recon", `stamp${i}`);
      Bun.spawnSync(["mkdir", "-p", snap]);
      run([AGE!, "-r", r, "-o", join(snap, "a.tar.gz.age")], "x\n");
      writeFileSync(join(snap, "MANIFEST"), run(["shasum", "-a", "256", "a.tar.gz.age"], "", snap));
    });
    return vol;
  }

  function retire(vol: string, id: string): { code: number; out: string } {
    const r = Bun.spawnSync([ZSH!, "-f", "-c", check()], {
      env: { ...process.env, TIER2_VOLUME: vol, TIER2_IDENTITY: id },
    });
    return { code: r.exitCode, out: r.stdout.toString() + r.stderr.toString() };
  }

  test.skipIf(!AGE || !KEYGEN || !ZSH)("says ALL-PQ when every named archive opens with the new key alone", () => {
    const k = mixedIdentity(scratch());
    const r = retire(drive([k.pq, k.pq]), k.id);
    expect(r.code).toBe(0);
    expect(r.out.trim()).toBe("ALL-PQ 2");
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("stops on an archive only the old key opens", () => {
    const k = mixedIdentity(scratch());
    const r = retire(drive([k.pq, k.classic]), k.id);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain("NEEDS THE OLD KEY");
    expect(r.out).not.toContain("ALL-PQ");
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("stops on a snapshot folder it cannot read, or one with no MANIFEST", () => {
    const k = mixedIdentity(scratch());
    for (const spoil of ["unreadable", "no-manifest"] as const) {
      const vol = drive([k.pq, k.classic]);
      const bad = join(vol, "talonsoclab/tier2/soc-recon/stamp1");
      if (spoil === "unreadable") Bun.spawnSync(["chmod", "000", bad]);
      else rmSync(join(bad, "MANIFEST"));
      const r = retire(vol, k.id);
      Bun.spawnSync(["chmod", "755", bad]);
      expect(r.code).not.toBe(0);
      expect(r.out).toContain("UNREADABLE OR NO MANIFEST");
      expect(r.out).not.toContain("ALL-PQ");
    }
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("stops when the identity holds no post-quantum key", () => {
    const d = scratch();
    run([KEYGEN!, "-pq=false", "-o", join(d, "classic.txt")]);
    const classic = run([KEYGEN!, "-y", join(d, "classic.txt")]).trim();
    const r = retire(drive([classic]), join(d, "classic.txt"));
    expect(r.code).not.toBe(0);
    expect(r.out).not.toContain("ALL-PQ");
  });

  test.skipIf(!AGE || !KEYGEN || !ZSH)("says nothing is all post-quantum on an empty drive", () => {
    const k = mixedIdentity(scratch());
    const vol = scratch();
    Bun.spawnSync(["mkdir", "-p", join(vol, "talonsoclab/tier2/soc-recon")]);
    const r = retire(vol, k.id);
    expect(r.code).not.toBe(0);
    expect(r.out).not.toContain("ALL-PQ");
  });
});

describe("the recipient is read once, and the restore opens any key", () => {
  test("tier2-snapshot names RECIPIENT only where it is set and inside load_recipient", () => {
    const body = fn(SNAPSHOT, "load_recipient");
    const outside = SNAPSHOT.replace(body, "").split("\n").filter((l) => l.includes("RECIPIENT") && !/RECIPIENT_(RE|LEN)/.test(l) && !/^\s*#/.test(l));
    expect(outside).toEqual(["RECIPIENT=$DEPLOY/tier2.recipient"]);
  });

  test("tier2-restore.sh decrypts with the whole identity and checks no recipient kind", () => {
    const restore = readFileSync(resolve(ROOT, "tools/tier2-restore.sh"), "utf8");
    const decrypts = restore.split("\n").filter((l) => /\bage -d\b/.test(l));
    expect(decrypts.length).toBeGreaterThan(0);
    for (const l of decrypts) expect(l).toContain('age -d -i "$IDENTITY" --');
    expect(restore).not.toMatch(/mlkem|pq_only|age1pq1/);
  });
});
