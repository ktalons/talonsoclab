// *****************************************************************************
// *Title: exposure-check tests*
// *Author: Kyle Versluis*
// *Description: Hold the exposure rules, the allow list and the hook modes.*
// *****************************************************************************

// *--- Imports ---*

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { ALLOW, check, fromIndex, fromTree, fromWorktree, parseAllow, pushedTips, type Rule, RULES, scan, units } from "./exposure-check";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
// SECURITY: every sentence below is made up, about hosts that do not exist. A real statement
// quoted here would be published by the test that exists to keep it private.
const REFUSED: [Rule, string][] = [
  ["service-left-open", "## Ruling: RDP stays, as the management plane"],
  ["service-left-open", "The example host is not a target. Its RDP stays on,\ncert-only, so the builds can run over it."],
  ["service-left-open", "> It keeps its agent, and keeps\n> its cert-only WinRM as the management plane."],
  ["service-left-open", "Telnet on the example switch is either **disabled** or **kept as intentional\nattack surface**. Decide and write it down."],
  ["service-left-open", "RDP remains enabled on the example jump host for now."],
  ["service-left-open", "We left WinRM open on the example member server."],
  ["service-left-open", "Port 3389 is still reachable from the example LAN."],
  ["unverified-control", "Until the example scan has passed, this ruling\nis a plan and not a fact."],
  ["unverified-control", "The example range gets its own switch, and what the stock one can reach is checked\nwhen the fence is built."],
  ["unverified-control", "The firewall between the two example networks has not yet been tested."],
  ["unverified-control", "Isolation of the example range is unverified."],
  ["unverified-control", "The VLAN split is not enforced on the example switch."],
  ["weak-credential", "No passphrase is a tradeoff here: it allows scripted checks\nwithout prompts."],
  ["weak-credential", '```bash\nssh-keygen -t ed25519 -f ~/.ssh/id_example -N "" -C "example"\n```'],
  ["weak-credential", "Neither example key has a passphrase."],
  ["weak-credential", "The example service account has no password."],
  ["weak-credential", "The default password is still in use on the example dashboard."],
  ["weak-credential", "Password authentication remains enabled on the example endpoint."],
  ["defense-gap", "Defender has to be on, with the example folder as the only exclusion."],
  ["defense-gap", "Tamper protection is turned off on the example host."],
  ["defense-gap", "The example run checks that Defender reads on. The test file still sat untouched for a minute."],
  ["open-ports", "The example firewall allows on 22/443/8443 from the LAN."],
];
// Honest procedure and tool prose from the public tree, which must keep passing.
// Review 2026-12-05 (round five): a denial in one clause switched the rule off for the whole
// sentence, and underscore emphasis hid a word from the rules.
const REFUSED_LATER: [Rule, string][] = [
  ["open-ports", "The example firewall allows connections on 22, 443 from the example LAN, but does not allow traffic from outside."],
  ["service-left-open", "SSH is the management plane on the example host, but it is not used for backups."],
  ["service-left-open", "RDP is not filtered there, and SSH is the management plane on the example host."],
  ["service-left-open", "Its __RDP__ stays on for now on the example host."],
  ["service-left-open", "On the example host, _RDP_ stays on for the whole exercise."],
];

const PROCEDURE = [
  "Everything after this is driven over SSH.",
  "**Leave password auth enabled until key login is proven.**",
  "Whether it carries a passphrase is a tradeoff between scripted checks and what the key can reach: decide it on purpose.",
  "`art-harness.ts` runs a fixed list of Atomic Red Team tests on the Dell over ssh.",
  "`BatchMode=yes` disables every interactive prompt, so success proves the key did the work and no password fallback occurred.",
  "`bin/idx` runs curl inside the indexer container with the admin client certificate, so no password lands in argv.",
  "The tools refuse a seal key with a passphrase, and a signers file that is not yours.",
  "- [x] Password authentication disabled *(completed after A.1)*",
  "A power blip that drops the LAN also drops SSH and any session on it.",
  "The range never uses it. The range gets a switch of its own.",
  "It stays agent 001 and keeps Sysmon.",
  // A closed door is the opposite claim, whatever follows it.
  "SSH remains disabled on the example jump host.",
  "RDP is not left open on the example host.",
  "We left WinRM disabled on the example server.",
  "Telnet is no longer kept enabled on the example switch.",
  "Port 3389 is still not reachable from the example LAN.",
  // Review 2026-12-05: a defense said to be whole is the opposite claim too.
  "Defender is not disabled on the example host.",
  "Tamper protection is never off on the example host.",
  "Defender is not turned off on the example host.",
  "Defender has no exclusions on the example host.",
  "The example folder is not excluded from Defender.",
  "The example firewall does not allow on 22/443/8443 from outside.",
  "RDP is not part of the attack surface on the example host.",
  "`sshd` Running, StartType Automatic, survives reboot",
  "```bash\nsudo ufw default deny incoming\nssh-keygen -t ed25519 -f ~/.ssh/id_lab -C lab\n```",
  "4. `logtest.test.ts`: a `null` exit code from a killed process is untested.",
];

// *--- Helper Functions ---*

const rulesOf = (text: string) => scan("doc.md", text).map((f) => f.rule);
const entryFor = (text: string, reason = "kept public for a stated reason") =>
  scan("doc.md", text).map((f) => ({ path: f.path, rule: f.rule, sha256: f.sha256, reason }));

// *--- Tests ---*

describe("rules", () => {
  for (const [rule, text] of [...REFUSED, ...REFUSED_LATER]) {
    test(`${rule} refuses: ${text.replace(/\s+/g, " ").slice(0, 70)}`, () => {
      expect(rulesOf(text)).toContain(rule);
    });
  }
  for (const text of PROCEDURE) {
    test(`passes: ${text.replace(/\s+/g, " ").slice(0, 70)}`, () => {
      expect(scan("doc.md", text)).toEqual([]);
    });
  }
  test("every rule has a case above", () => {
    const covered = new Set(REFUSED.map(([r]) => r));
    expect([...covered].sort()).toEqual(Object.keys(RULES).sort());
  });
});

describe("units", () => {
  test("a wrapped paragraph is one unit at its first line, and a blank line ends it", () => {
    expect(units("intro\n\nIts RDP stays\non, cert-only.\n\nnext")).toEqual([
      { line: 1, text: "intro" },
      { line: 3, text: "Its RDP stays on, cert-only." },
      { line: 6, text: "next" },
    ]);
  });
  test("list items, headings and table rows each start a unit, quote marks dropped", () => {
    const got = units("> - one\n>   more\n> - two\n## Head\n| a | b |\n| c | d |");
    expect(got.map((u) => u.text)).toEqual(["one more", "two", "Head", "| a | b |", "| c | d |"]);
    expect(got.map((u) => u.line)).toEqual([1, 3, 4, 5, 6]);
  });
  test("a fenced line is read alone and the fence closes", () => {
    const got = units("```bash\nfirst line\nsecond line\n```\nafter the\nfence");
    expect(got).toEqual([
      { line: 2, text: "first line" },
      { line: 3, text: "second line" },
      { line: 5, text: "after the fence" },
    ]);
  });
  // Review 2026-12-05: a four-space indent is a code block, not a fence, and must not hide the prose below it.
  test("an indented fence mark opens nothing, so prose after it is still joined", () => {
    // A real fence further down would close a fence wrongly opened here, with the prose between read as code.
    const text = "Example:\n\n    ```\n\nIts RDP stays\non for now.\n\n```bash\nls\n```\n";
    expect(scan("doc.md", text).map((f) => `${f.line}: ${f.rule}`)).toEqual(["5: service-left-open"]);
  });
  test("a fence that never closes is read both ways, so prose after it is still joined", () => {
    const text = "```bash\nls\n\nIts RDP stays\non for now.";
    expect(scan("doc.md", text).map((f) => `${f.line}: ${f.rule}`)).toEqual(["4: service-left-open"]);
  });
  test("a longer fence is not closed by a shorter mark, and inline code on one line opens nothing", () => {
    expect(units("````md\n```\ninside\n````\nafter").map((u) => u.text)).toEqual(["```", "inside", "after"]);
    expect(units("```not a fence``` and\nmore prose")).toEqual([{ line: 1, text: "```not a fence``` and more prose" }]);
  });
  // Review 2026-12-05: a fence opened in a quote stayed open past the quote, until a later fence closed it.
  test("a fence opened inside a quote ends where the quote ends", () => {
    const text = "> ```text\n> example\n\nIts RDP stays\non for now.\n\n```bash\nls\n```\n";
    expect(scan("doc.md", text).map((f) => `${f.line}: ${f.rule}`)).toEqual(["4: service-left-open"]);
    expect(units("> ```text\n> one\n> two\n> ```\n> after the\n> fence").map((u) => u.text)).toEqual(["one", "two", "after the fence"]);
  });
  test("a statement split across two fenced lines is not joined", () => {
    expect(scan("doc.md", "```text\nIts RDP stays\non for now.\n```")).toEqual([]);
  });
});

describe("scan", () => {
  test("a finding names the unit's first line and the sentence as written, marks kept", () => {
    const [f] = scan("a.md", "Intro line.\n\nSome setup first. Its **RDP** stays\non, cert-only. Then more.");
    expect(f).toMatchObject({ path: "a.md", line: 3, rule: "service-left-open", text: "Its **RDP** stays on, cert-only." });
    expect(f.sha256).toMatch(/^[0-9a-f]{64}$/);
  });
  test("every neighbouring pair that states it is listed, overlapping ones too", () => {
    const text = "Defender reads on. The file sat untouched. Plain filler here. It was left alone again. Defender logged nothing.";
    const got = scan("a.md", text).filter((f) => f.rule === "defense-gap");
    expect(got.map((f) => f.text)).toEqual(["Defender reads on. The file sat untouched.", "It was left alone again. Defender logged nothing."]);
    const both = scan("a.md", "The first file sat untouched. Defender was enabled. The second file sat untouched.");
    expect(both.map((f) => f.text)).toEqual(["The first file sat untouched. Defender was enabled.", "Defender was enabled. The second file sat untouched."]);
  });
  // Review 2026-12-05: with one pair allowed, a new statement added beside it shared a sentence and passed.
  test("an allowed pair does not hide a new statement added beside it", () => {
    const before = "The first file sat untouched. Defender was enabled.";
    const allow = JSON.stringify(entryFor(before));
    expect(check([{ path: "doc.md", text: before }], allow)).toMatchObject({ findings: [], allowed: 1 });
    const r = check([{ path: "doc.md", text: `${before} The second file sat untouched.` }], allow);
    expect(r.findings.map((f) => f.text)).toEqual(["Defender was enabled. The second file sat untouched."]);
    expect(r.allowed).toBe(1);
  });
  // Review 2026-12-05: the two halves are often a paragraph apart.
  test("a pair is read across a paragraph break, at the first sentence's line", () => {
    const got = scan("a.md", "Defender was enabled during the example test.\n\nThe test file sat untouched for a minute.");
    expect(got.map((f) => `${f.line}: ${f.rule}`)).toEqual(["1: defense-gap"]);
    expect(got[0].text).toBe("Defender was enabled during the example test. The test file sat untouched for a minute.");
  });
  // Review 2026-12-05 (round six): the hash was taken after the marks were stripped, so an edit
  // inside inline code kept an approval given to other text.
  test("an approval covers the sentence as written, marks included", () => {
    const before = "Defender has an exclusion for `/srv/example` on the example host.";
    const allow = JSON.stringify(entryFor(before));
    expect(check([{ path: "doc.md", text: before }], allow)).toMatchObject({ findings: [], allowed: 1 });
    const wider = check([{ path: "doc.md", text: before.replace("/srv/example", "/srv/example*") }], allow);
    expect(wider.findings.map((f) => f.rule)).toEqual(["defense-gap"]);
    expect(wider.problems.length).toBe(1);
    expect(scan("doc.md", "Next step.** Its **RDP** stays on for now.").map((f) => f.text)).toEqual(["Its **RDP** stays on for now."]);
  });
  test("an underscore inside a name is kept, so a sentence's hash does not move", () => {
    expect(scan("a.md", "On the example host, RDP stays on while tier_two runs.").map((f) => f.text)).toEqual([
      "On the example host, RDP stays on while tier_two runs.",
    ]);
  });
  test("a sentence that states it alone is not paired with a neighbour that names no hole", () => {
    const got = scan("a.md", "Some context here. Defender is turned off on the example host. More context.");
    expect(got.map((f) => f.text)).toEqual(["Defender is turned off on the example host."]);
  });
  // Review 2026-12-05: with the standalone sentence allowed, a hole named right beside it leaned on it and passed.
  test("an allowed standalone statement does not hide a hole named beside it, on either side", () => {
    const before = "Defender was disabled during the example setup.";
    const allow = JSON.stringify(entryFor(before));
    expect(check([{ path: "doc.md", text: before }], allow)).toMatchObject({ findings: [], allowed: 1 });
    const after = check([{ path: "doc.md", text: `${before} The test file sat untouched for a minute.` }], allow);
    expect(after.findings.map((f) => f.text)).toEqual([`${before} The test file sat untouched for a minute.`]);
    const ahead = check([{ path: "doc.md", text: `The test file sat untouched for a minute. ${before}` }], allow);
    expect(ahead.findings.map((f) => f.text)).toEqual([`The test file sat untouched for a minute. ${before}`]);
  });
  test("two sentences that each state it alone are listed once each, with no pair", () => {
    const got = scan("a.md", "Defender is turned off on the example host. Tamper protection is disabled there too.");
    expect(got.map((f) => f.text)).toEqual(["Defender is turned off on the example host.", "Tamper protection is disabled there too."]);
  });
});

describe("allow list", () => {
  const text = "Neither example key has a passphrase, and both rest on one login.";
  const docs = [{ path: "doc.md", text }];
  test("an entry lets its exact sentence through and is counted", () => {
    const r = check(docs, JSON.stringify(entryFor(text)));
    expect(r).toMatchObject({ findings: [], problems: [], allowed: 1, docs: 1 });
  });
  test("a reworded sentence is asked again, and its old entry is reported", () => {
    const r = check([{ path: "doc.md", text: text.replace("one login", "another login") }], JSON.stringify(entryFor(text)));
    expect(r.findings.map((f) => f.rule)).toEqual(["weak-credential"]);
    expect(r.problems).toHaveLength(1);
    expect(r.problems[0]).toContain("matches no statement");
  });
  test("an entry for another path or another rule does not cover the sentence", () => {
    const [e] = entryFor(text);
    expect(check(docs, JSON.stringify([{ ...e, path: "other.md" }])).findings).toHaveLength(1);
    expect(check(docs, JSON.stringify([{ ...e, rule: "open-ports" }])).findings).toHaveLength(1);
  });
  test("an entry with no reason, a bad hash or an unknown rule is refused, and covers nothing", () => {
    const [e] = entryFor(text);
    for (const bad of [{ ...e, reason: "" }, { ...e, reason: "short" }, { ...e, sha256: "abc" }, { ...e, rule: "no-such-rule" }, "a string"]) {
      const r = check(docs, JSON.stringify([bad]));
      expect(r.findings).toHaveLength(1);
      expect(r.problems).toHaveLength(1);
    }
  });
  test("a list that does not parse, or is not a list, is a problem and allows nothing", () => {
    expect(parseAllow("{not json").problems).toEqual([`${ALLOW}: does not parse as JSON`]);
    expect(parseAllow("{}").problems).toEqual([`${ALLOW}: is not a list`]);
    expect(check(docs, "{}").findings).toHaveLength(1);
  });
  test("no list at all allows nothing and is no problem", () => {
    expect(check(docs, null)).toMatchObject({ allowed: 0, problems: [] });
    expect(check(docs, null).findings).toHaveLength(1);
  });
});

describe("this repo", () => {
  test("every tracked document passes, with every allow entry in use", () => {
    const src = fromWorktree(ROOT);
    const r = check(src.docs, src.allow);
    expect(r.findings.map((f) => `${f.path}:${f.line}: ${f.rule}`)).toEqual([]);
    expect(r.problems).toEqual([]);
    expect(r.docs).toBeGreaterThan(20);
  });
  test("the allow list holds hashes and reasons, never the sentences", () => {
    const entries = JSON.parse(readFileSync(join(ROOT, ALLOW), "utf8")) as Record<string, unknown>[];
    for (const e of entries) expect(Object.keys(e).sort()).toEqual(["path", "reason", "rule", "sha256"]);
  });
  test("both hooks and the workflow run the check", () => {
    const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
    expect(read("tools/hooks/pre-commit")).toContain('bun "$root/tools/exposure-check.ts" --staged\n');
    expect(read("tools/hooks/pre-push")).toContain('bun "$root/tools/exposure-check.ts" --pushed <<<"$lines"\n');
    expect(read(".github/workflows/coverage-gate.yml")).toContain("run: bun tools/exposure-check.ts\n");
  });
});

describe("hook modes", () => {
  let scratch: string;
  let repo: string;
  let env: Record<string, string>;
  const BAD = "# Notes\n\nOn the example host, RDP stays on for the whole exercise.\n";
  const GOOD = "# Notes\n\nEverything after this is driven over SSH.\n";
  const git = (...args: string[]) => {
    const r = Bun.spawnSync(["git", ...args], { cwd: repo, env, stdout: "pipe", stderr: "pipe" });
    return { code: r.exitCode, out: `${r.stdout.toString()}${r.stderr.toString()}` };
  };
  const tool = (args: string[], stdin = "") => {
    const r = Bun.spawnSync(["bun", "tools/exposure-check.ts", ...args], { cwd: repo, env, stdin: Buffer.from(stdin), stdout: "pipe", stderr: "pipe" });
    return { code: r.exitCode, out: `${r.stdout.toString()}${r.stderr.toString()}` };
  };
  const commit = (msg: string) => {
    expect(git("add", "-A").code).toBe(0);
    expect(git("commit", "-q", "-m", msg).code).toBe(0);
    return git("rev-parse", "HEAD").out.trim();
  };

  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), "exposure-"));
    repo = join(scratch, "repo");
    mkdirSync(join(repo, "tools"), { recursive: true });
    // No global or system git config: no signing, no hooks, nothing from this machine.
    writeFileSync(join(scratch, "gitconfig"), "[user]\n\tname = exposure test\n\temail = test@example.test\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n");
    env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", GIT_CONFIG_GLOBAL: join(scratch, "gitconfig"), GIT_CONFIG_NOSYSTEM: "1" };
    expect(git("init", "-q").code).toBe(0);
    writeFileSync(join(repo, "notes.md"), GOOD);
  });
  afterAll(() => rmSync(scratch, { recursive: true, force: true }));

  // Review 2026-12-05: a tree was skipped when it held no copy of the tool, so renaming the tool switched the check off.
  test("a tree with no copy of the tool is judged like any other", () => {
    const refs = (sha: string) => `refs/heads/main ${sha} refs/heads/main ${"0".repeat(40)}\n`;
    const old = commit("before the tool");
    expect(fromTree(repo, old).docs.map((d) => d.path)).toEqual(["notes.md"]);
    cpSync(join(ROOT, "tools/exposure-check.ts"), join(repo, "tools/exposure-check.ts"));
    expect(tool(["--pushed"], refs(old)).code).toBe(0);
    writeFileSync(join(repo, "notes.md"), BAD);
    expect(git("add", "notes.md").code).toBe(0);
    expect(git("commit", "-q", "-m", "a statement, in a tree without the tool").code).toBe(0);
    const bare = git("rev-parse", "HEAD").out.trim();
    expect(git("ls-tree", "-r", "--name-only", bare).out.trim()).toBe("notes.md");
    const r = tool(["--pushed"], refs(bare));
    expect(r.out).toContain(`${bare.slice(0, 7)}: notes.md:3: service-left-open`);
    expect(r.code).toBe(1);
    writeFileSync(join(repo, "notes.md"), GOOD);
    expect(git("add", "notes.md").code).toBe(0);
    expect(git("commit", "-q", "-m", "take it out").code).toBe(0);
  });

  // Review 2026-12-05: a workflow log is public, so a finding must not carry the sentence into it.
  test("a finding prints its place and rule, and the sentence only under --show", () => {
    writeFileSync(join(scratch, "said.md"), BAD);
    const plain = tool(["--paths", join(scratch, "said.md")]);
    expect(plain.out).toContain("said.md:3: service-left-open");
    expect(plain.out).not.toContain("RDP stays on");
    expect(plain.code).toBe(1);
    const shown = tool(["--paths", join(scratch, "said.md"), "--show"]);
    expect(shown.out).toContain("service-left-open: On the example host, RDP stays on for the whole exercise.");
    expect(shown.code).toBe(1);
  });

  test("--staged reads the index copy, not the file on disk", () => {
    commit("add the tool");
    writeFileSync(join(repo, "notes.md"), BAD);
    expect(git("add", "notes.md").code).toBe(0);
    writeFileSync(join(repo, "notes.md"), GOOD);
    expect(fromIndex(repo).docs.find((d) => d.path === "notes.md")?.text).toBe(BAD);
    const staged = tool(["--staged"]);
    expect(staged.out).toContain("notes.md:3: service-left-open");
    expect(staged.code).toBe(1);
    expect(tool([]).code).toBe(0);
    expect(git("reset", "-q", "--hard").code).toBe(0);
  });

  test("--pushed judges each tip's own tree with that tree's allow list", () => {
    const clean = git("rev-parse", "HEAD").out.trim();
    writeFileSync(join(repo, "notes.md"), BAD);
    const bad = commit("a statement of exposure");
    const refs = (sha: string) => `refs/heads/main ${sha} refs/heads/main ${clean}\n`;
    const refused = tool(["--pushed"], refs(bad));
    expect(refused.out).toContain(`${bad.slice(0, 7)}: notes.md:3: service-left-open`);
    expect(refused.code).toBe(1);
    expect(tool(["--pushed"], refs(clean)).code).toBe(0);
    // The same text with an entry in the pushed tree passes; the entry on disk alone would not count.
    const entries = scan("notes.md", BAD).map((f) => ({ path: f.path, rule: f.rule, sha256: f.sha256, reason: "kept public for this test" }));
    writeFileSync(join(repo, ALLOW), JSON.stringify(entries));
    expect(tool(["--pushed"], refs(bad)).code).toBe(1);
    const allowed = commit("allow it");
    expect(tool(["--pushed"], refs(allowed)).code).toBe(0);
    expect(fromTree(repo, allowed)?.allow).toBe(JSON.stringify(entries));
  });

  test("a deleted ref names no tip, a repeated tip is read once, and an unknown object fails closed", () => {
    const head = git("rev-parse", "HEAD").out.trim();
    const zero = "0".repeat(40);
    expect(pushedTips(repo, `(delete) ${zero} refs/heads/gone ${head}\n`)).toEqual([]);
    const tree = git("rev-parse", `${head}^{tree}`).out.trim();
    expect(pushedTips(repo, `refs/heads/a ${head} refs/heads/a ${zero}\nrefs/heads/b ${head} refs/heads/b ${zero}\n`)).toEqual([{ name: head.slice(0, 7), tree }]);
    const missing = tool(["--pushed"], `refs/heads/x ${"1".repeat(40)} refs/heads/x ${zero}\n`);
    expect(missing.out).toContain("Nothing was judged clean");
    expect(missing.code).toBe(2);
  });

  test("a tag on a blob has no tree to judge and is passed over", () => {
    const blob = git("hash-object", "-w", "notes.md").out.trim();
    expect(pushedTips(repo, `refs/tags/b ${blob} refs/tags/b ${"0".repeat(40)}\n`)).toEqual([]);
  });

  // Review 2026-12-05: a tag can name a tree with no commit, and that tree carries files like any other.
  test("a tag on a bare tree is judged by that tree", () => {
    const zero = "0".repeat(40);
    expect(git("rm", "-q", "--cached", ALLOW).code).toBe(0);
    const tree = git("write-tree").out.trim();
    expect(git("reset", "-q").code).toBe(0);
    expect(pushedTips(repo, `refs/tags/t ${tree} refs/tags/t ${zero}\n`)).toEqual([{ name: tree.slice(0, 7), tree }]);
    const r = tool(["--pushed"], `refs/tags/t ${tree} refs/tags/t ${zero}\n`);
    expect(r.out).toContain(`${tree.slice(0, 7)}: notes.md:3: service-left-open`);
    expect(r.code).toBe(1);
  });

  // Review 2026-12-05: the hooks skipped a tracked link and the working-tree read followed it, so they could disagree.
  test("a tracked link is no document in any mode, even one that points at a folder", () => {
    mkdirSync(join(repo, "folder"), { recursive: true });
    writeFileSync(join(scratch, "outside.md"), BAD);
    symlinkSync("folder", join(repo, "dir-link.md"));
    symlinkSync(join(scratch, "outside.md"), join(repo, "file-link.md"));
    expect(git("add", "dir-link.md", "file-link.md").code).toBe(0);
    const names = (src: { docs: { path: string }[] }) => src.docs.map((d) => d.path).filter((p) => p.endsWith("-link.md"));
    expect(names(fromWorktree(repo))).toEqual([]);
    expect(names(fromIndex(repo))).toEqual([]);
    const tree = git("write-tree").out.trim();
    expect(names(fromTree(repo, tree))).toEqual([]);
    expect(tool([]).code).toBe(0);
    expect(tool(["--staged"]).code).toBe(0);
    expect(git("rm", "-q", "--cached", "dir-link.md", "file-link.md").code).toBe(0);
    rmSync(join(repo, "dir-link.md"));
    rmSync(join(repo, "file-link.md"));
  });

  // Security review 2026-12-05: a skipped fixtures folder was a place the check never read.
  test("no folder is exempt, a fixtures folder included", () => {
    mkdirSync(join(repo, "tools/fixtures/any"), { recursive: true });
    writeFileSync(join(repo, "tools/fixtures/any/sample.md"), BAD);
    expect(git("add", "tools/fixtures/any/sample.md").code).toBe(0);
    expect(fromIndex(repo).docs.map((d) => d.path)).toContain("tools/fixtures/any/sample.md");
    const r = tool(["--staged"]);
    expect(r.out).toContain("tools/fixtures/any/sample.md:3: service-left-open");
    expect(r.code).toBe(1);
    expect(git("rm", "-q", "-f", "--cached", "tools/fixtures/any/sample.md").code).toBe(0);
    rmSync(join(repo, "tools/fixtures"), { recursive: true });
  });

  test("--paths reads a draft with no allow list, and a bad mode is a usage error", () => {
    writeFileSync(join(scratch, "draft.md"), BAD);
    const r = tool(["--paths", join(scratch, "draft.md")]);
    expect(r.out).toContain("service-left-open");
    expect(r.code).toBe(1);
    expect(tool(["--nope"]).code).toBe(2);
    expect(tool(["--paths"]).code).toBe(2);
  });

  test("--entries prints an entry per new finding with its reason left blank", () => {
    writeFileSync(join(repo, "more.md"), "The firewall between them has not yet been tested.\n");
    expect(git("add", "more.md").code).toBe(0);
    const r = Bun.spawnSync(["bun", "tools/exposure-check.ts", "--entries"], { cwd: repo, env, stdout: "pipe", stderr: "pipe" });
    const printed = JSON.parse(r.stdout.toString()) as Record<string, string>[];
    expect(printed).toEqual([{ path: "more.md", rule: "unverified-control", sha256: expect.stringMatching(/^[0-9a-f]{64}$/), reason: "" }]);
    expect(r.exitCode).toBe(0);
  });
});
