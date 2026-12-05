#!/usr/bin/env bun
// *****************************************************************************
// *Title: exposure-check*
// *Author: Kyle Versluis*
// *Description: Refuse tracked prose that states the lab's live exposure.*
// *****************************************************************************

// *--- Imports ---*

import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
// Statements that stay public on purpose: one entry per sentence, each with its reason.
export const ALLOW = "tools/exposure-allow.json";
const USAGE = `usage: bun tools/exposure-check.ts [mode] [--no-allow] [--show]

modes (one at most; default: every tracked .md file, as it sits in the working tree)
  --staged          the index copy of every tracked .md file (the pre-commit hook)
  --pushed          the tree of every commit or tag named on stdin in pre-push format
  --paths <p>...    files on disk, tracked or not, with no allow list (a draft)
  --entries         print an allow entry for each finding, its reason left blank

  --no-allow        ignore ${ALLOW}, so every statement is listed
  --show            print each sentence beside its place (never in a hook or a workflow)
`;
// SECURITY: read the objects a commit or a push holds, never what a replace ref points at.
const GIT_ENV = { ...process.env, GIT_NO_REPLACE_OBJECTS: "1", GIT_GRAFT_FILE: "/dev/null" };
// A regular file's mode in the index or a tree. A link (120000) and a submodule (160000) are not read.
const REGULAR = /^100(?:644|755)$/;
const re = (src: string) => new RegExp(src, "i");
const SERVICE = String.raw`\b(?:ssh|sshd|openssh|rdp|remote desktop|winrm|smb|telnet|vnc|port \d{2,5})\b`;
const STAYS = String.raw`\b(?:stays?|remains?|(?:is|are) (?:left|kept)|left|kept|still)\b`;
const OPEN = String.raw`\b(?:on|open|enabled|up|reachable|listening|exposed)\b`;
const CLOSED = String.raw`(?:not|never|disabled|closed|off|blocked|denied|filtered|unreachable|removed|stopped)\b`;
const NOT_NEGATED = String.raw`(?<!\b(?:not|never|no longer)\s+)(?<!n't\s+)`;
const NEG = String.raw`(?:not|never|no)\b`;
// SECURITY: a denial is read only in the clause it governs. Read across the whole sentence,
// a "not" in some other clause would switch the rule off for a statement beside it.
const NOT_DENIED = String.raw`(?<!(?:\b(?:not|never|no longer)|n't)\b[^.,;:]{0,40})`;
const CONTROL = String.raw`\b(?:fenc(?:e|ing)|firewall|isolation|segmentation|vlans?|acls?|air.?gap|hardening|lockdown)\b`;
const UNPROVEN = String.raw`\b(?:(?:not yet|never)(?: been)?|(?:has|have|is|are|was) not(?: yet)?(?: been)?|hasn't been|isn't)\s+(?:\w+\s+)?(?:tested|verified|checked|proven|scanned|audited|confirmed|enforced)\b|\b(?:untested|unverified|unproven|unchecked|unenforced)\b|\b(?:tested|verified|checked|proven|scanned)\s+(?:when|once|after|later)\b`;
const DEFENSE = String.raw`\b(?:defender|anti-?virus|edr|real-time protection|tamper protection|firewall|ufw|apparmor|selinux|secure boot|credential guard|smartscreen|asr rules?)\b`;
const GAP = String.raw`${NOT_NEGATED}\b(?:is|are|was|were|stays?|remains?|left|kept|turned|switched|runs?|running)\s+(?:(?!${NEG})\w+\s+)?(?:off|disabled|unconfined|permissive)\b|(?<!\b(?:no|zero|without|without any)\s+)\bexclusions?\b|\bexclusionpath\b|(?<!\b(?:not|never)\s+)\bexcluded\b|\bdid not (?:act|block|detect|fire|stop|catch)\b|\b(?:sat|left|was left) (?:untouched|alone)\b|\bnot enforc\w+|\bcomplain mode\b`;

// *--- Types ---*

export type Rule = "service-left-open" | "unverified-control" | "weak-credential" | "defense-gap" | "open-ports";

export interface Unit {
  line: number;
  text: string;
}

export interface Finding {
  path: string;
  line: number;
  rule: Rule;
  text: string;
  sha256: string;
}

export interface AllowEntry {
  path: string;
  rule: string;
  sha256: string;
  reason: string;
}

export interface Doc {
  path: string;
  text: string;
}

export interface Result {
  findings: Finding[];
  allowed: number;
  problems: string[];
  docs: number;
}

// *--- Rules ---*

// Each rule reads one lowercase sentence. The first match names the finding.
export const RULES: Record<Rule, RegExp[][]> = {
  // A remote door said to stay open: every pattern in one inner list must match.
  "service-left-open": [
    // NOTE: "remains disabled on the host" is the opposite claim, so a negation or a closed state ends the match.
    [re(`${SERVICE}.{0,60}?${NOT_NEGATED}${STAYS}\\s+(?:(?!${CLOSED})\\w+\\s+){0,2}?${OPEN}`)],
    [re(`${NOT_NEGATED}\\b(?:keeps?|kept|keeping|leaves?|leaving|left)\\b.{0,40}?${SERVICE}\\s+(?:(?!${CLOSED})\\w+\\s+){0,3}?(?:on|open|enabled)\\b`)],
    [re(SERVICE), re(`${NOT_DENIED}\\b(?:management plane|attack surface)\\b`)],
  ],
  // A control named as not yet proven, or to be proven later.
  "unverified-control": [[re(CONTROL), re(UNPROVEN)], [/\ba plan(?:,| and) not a fact\b/i]],
  "weak-credential": [
    [/\b(?:no|without (?:a|any)|empty|blank) passphrase\b/i],
    // "no password" alone is too common in honest prose; it counts beside the account it is said of.
    [/\b(?:accounts?|users?|logins?|admin\w*|root)\b.{0,30}?\b(?:has|have|with) (?:no|an? (?:empty|blank)) password\b/i],
    [/\bpass(?:phrase|word)-?less\b/i],
    [/\b(?:neither|no|none of the) (?:\w+ ){0,2}?(?:has|have|carr(?:y|ies)|uses?) a pass(?:phrase|word)\b/i],
    [/\bssh-keygen\b.*\s-N\s*(?:""|'')/i],
    [/\bdefault (?:password|credential)s?\b.{0,50}?\b(?:still|unchanged|in use|not (?:yet )?(?:changed|rotated))\b/i],
    [/\bpassword auth(?:entication)?\b.{0,30}?\b(?:stays?|remains?|is left|still) (?:on|enabled)\b/i],
  ],
  // A named defense with a hole in it. Also read across two neighbouring sentences.
  "defense-gap": [[re(DEFENSE), re(GAP)]],
  "open-ports": [[re(`${NOT_NEGATED}\\b(?:allow(?:s|ed|ing)?|open(?:ed|s)?|listen(?:s|ing)|exposed|reachable)\\b.{0,60}?\\b(?:on|ports?)\\s+\\d{2,5}(?:\\s*(?:\\/|,|and)\\s*\\d{2,5})+`)]],
};
// Rules also read across two neighbouring sentences, each with the half a neighbour must add.
const PAIRED = new Map<Rule, RegExp>([["defense-gap", re(GAP)]]);

// *--- Helper Functions ---*

function git(root: string, args: string[], input?: string): Buffer {
  return execFileSync("git", ["-C", root, ...args], { input, env: GIT_ENV, maxBuffer: 1 << 28, stdio: ["pipe", "pipe", "pipe"] });
}

const sha256 = (s: string) => new Bun.CryptoHasher("sha256").update(s).digest("hex");

const hits = (rule: Rule, s: string) => RULES[rule].some((all) => all.every((p) => p.test(s)));

/** The contents of many blobs from one git process, in the order asked. */
function blobs(root: string, shas: string[]): string[] {
  if (shas.length === 0) return [];
  const out = git(root, ["cat-file", "--batch"], `${shas.join("\n")}\n`);
  let at = 0;
  return shas.map((sha) => {
    const nl = out.indexOf(0x0a, at);
    const m = /^[0-9a-f]+ blob (\d+)$/.exec(out.subarray(at, nl).toString());
    if (!m) throw new Error(`git could not read blob ${sha}`);
    const size = Number(m[1]);
    at = nl + 1 + size + 1;
    return out.subarray(nl + 1, nl + 1 + size).toString("utf8");
  });
}

// SECURITY: no folder is exempt. A folder the check never reads is a place a statement could sit.
const wanted = (path: string) => path.toLowerCase().endsWith(".md") || path === ALLOW;

/** Split what a listing holds into the documents and the allow list's text. */
function split(entries: Doc[]): { docs: Doc[]; allow: string | null } {
  return { docs: entries.filter((e) => e.path !== ALLOW), allow: entries.find((e) => e.path === ALLOW)?.text ?? null };
}

/** Regular files a "mode sha" listing names, read as blobs. A link or a submodule is no document. */
function fromListing(root: string, rows: { mode: string; sha: string; path: string }[]): Doc[] {
  const keep = rows.filter((r) => REGULAR.test(r.mode) && wanted(r.path));
  const texts = blobs(
    root,
    keep.map((r) => r.sha),
  );
  return keep.map((r, i) => ({ path: r.path, text: texts[i] }));
}

// *--- Core Logic ---*

/** Prose units from lines, with fences read as Markdown reads them when fenced is true. */
function parse(lines: string[], first: number, fenced: boolean): Unit[] {
  const out: Unit[] = [];
  let fence: { mark: string; at: number; depth: number } | null = null;
  let cur: { line: number; parts: string[] } | null = null;
  const flush = () => {
    if (cur) out.push({ line: cur.line, text: cur.parts.join(" ").replace(/\s+/g, " ").trim() });
    cur = null;
  };
  lines.forEach((raw, i) => {
    const quote = /^(?:\s{0,3}>\s?)+/.exec(raw)?.[0] ?? "";
    const depth = quote.split(">").length - 1;
    const body = raw.slice(quote.length).replace(/\t/g, "    ");
    // SECURITY: a fence opened inside a quote ends where the quote ends. Left open, it would
    // read the prose after the quote one line at a time until some later fence closed it.
    if (fence && depth < fence.depth) fence = null;
    const t = body.trim();
    // NOTE: four or more spaces of indent is an indented code block, not a fence, and a backtick
    // fence's first line holds no second backtick run. Either would leave the rest read as code.
    const m = fenced && body.length - body.trimStart().length <= 3 ? /^(`{3,}|~{3,})(.*)$/.exec(t) : null;
    const mark = m && !(m[1][0] === "`" && m[2].includes("`")) ? m[1] : null;
    if (fence) {
      if (mark?.startsWith(fence.mark) && m?.[2].trim() === "") fence = null;
      else if (t) out.push({ line: first + i, text: t.replace(/\s+/g, " ") });
      return;
    }
    if (mark) {
      flush();
      fence = { mark, at: i, depth };
      return;
    }
    if (!t) return flush();
    if (/^(?:[-*+]\s|\d+[.)]\s|#{1,6}\s|\|)/.test(t)) flush();
    cur ??= { line: first + i, parts: [] };
    cur.parts.push(t.replace(/^(?:[-*+]\s+(?:\[[ xX]\]\s+)?|\d+[.)]\s+|#{1,6}\s+)/, ""));
  });
  flush();
  // SECURITY: a fence that never closes is read both ways, so prose after it is still joined.
  const open = fence as { at: number } | null;
  if (open) out.push(...parse(lines.slice(open.at + 1), first + open.at + 1, false));
  return out;
}

/** Markdown as units of prose: one per paragraph, list item, heading or table row, and one per fenced line. */
export function units(text: string): Unit[] {
  return parse(text.split("\n"), 1, true);
}

/** Every statement in one document that a rule refuses. */
export function scan(path: string, text: string): Finding[] {
  const out: Finding[] = [];
  // SECURITY: a finding carries the sentence as written, and its hash covers that. Hashed after
  // the marks were stripped, an edit inside inline code would keep an approval given to other text.
  const add = (line: number, rule: Rule, raw: string) => out.push({ path, line, rule, text: raw, sha256: sha256(raw) });
  // Emphasis and code marks sit inside the phrases the rules read. An underscore is a word
  // character, so one used for emphasis hides its word from the rules; one inside a name stays.
  const clean = (raw: string) => raw.replace(/[*`]/g, "").replace(/(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])/g, "");
  // NOTE: the split allows for marks between a full stop and the space, and before the capital,
  // so a sentence ends where it would with the marks taken out.
  const sentences = units(text).flatMap((u) =>
    u.text
      .split(/(?<=[.!?][*`_]{0,3})\s+(?=[*`_]{0,3}[A-Z"'(\[])/)
      .map((raw) => ({ line: u.line, raw, text: clean(raw) }))
      .filter((s) => s.text),
  );
  for (const rule of Object.keys(RULES) as Rule[]) {
    const alone = sentences.map((s) => hits(rule, s.text));
    sentences.forEach((s, i) => {
      if (alone[i]) add(s.line, rule, s.raw);
      const half = PAIRED.get(rule);
      if (!half || i === 0 || (alone[i] && alone[i - 1])) return;
      // SECURITY: every neighbouring pair is read, overlapping ones too, and beside a sentence that
      // states it alone as well. Skipping either would let an allowed statement hide a new one
      // added next to it. Beside such a sentence, the neighbour must name a hole itself.
      const prev = sentences[i - 1];
      const other = alone[i] ? prev.text : alone[i - 1] ? s.text : null;
      if (other !== null && !half.test(other)) return;
      if (hits(rule, `${prev.text} ${s.text}`)) add(prev.line, rule, `${prev.raw} ${s.raw}`);
    });
  }
  return out.sort((a, b) => a.line - b.line);
}

/** The allow list's entries, or the reason it cannot be trusted. */
export function parseAllow(text: string | null): { entries: AllowEntry[]; problems: string[] } {
  if (text === null) return { entries: [], problems: [] };
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { entries: [], problems: [`${ALLOW}: does not parse as JSON`] };
  }
  if (!Array.isArray(raw)) return { entries: [], problems: [`${ALLOW}: is not a list`] };
  const problems: string[] = [];
  const entries: AllowEntry[] = [];
  raw.forEach((e, i) => {
    const bad = (why: string) => problems.push(`${ALLOW}: entry ${i + 1} ${why}`);
    if (typeof e !== "object" || e === null) return bad("is not an object");
    const { path, rule, sha256: hash, reason } = e as Record<string, unknown>;
    if (typeof path !== "string" || typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) return bad("needs a path and a sha256");
    if (typeof rule !== "string" || !(rule in RULES)) return bad("names no rule this tool has");
    // SECURITY: an entry is a decision to keep a statement public, so it says why.
    if (typeof reason !== "string" || reason.trim().length < 10) return bad("gives no reason");
    entries.push({ path, rule, sha256: hash, reason });
  });
  return { entries, problems };
}

/** Scan documents and hold the result against the allow list. */
export function check(docs: Doc[], allowText: string | null): Result {
  const { entries, problems } = parseAllow(allowText);
  const key = (e: { path: string; rule: string; sha256: string }) => `${e.path}\0${e.rule}\0${e.sha256}`;
  const unused = new Map(entries.map((e) => [key(e), e]));
  const allowed = new Set(unused.keys());
  const findings: Finding[] = [];
  let passed = 0;
  for (const d of docs) {
    for (const f of scan(d.path, d.text)) {
      unused.delete(key(f));
      if (allowed.has(key(f))) passed++;
      else findings.push(f);
    }
  }
  // An entry that matches nothing allows a sentence nobody has read: it comes out with the sentence.
  for (const e of unused.values()) problems.push(`${ALLOW}: the entry for ${e.path} (${e.rule}, ${e.sha256.slice(0, 12)}) matches no statement`);
  return { findings, allowed: passed, problems, docs: docs.length };
}

/** The index as mode, blob and path. */
function indexRows(root: string): { mode: string; sha: string; path: string }[] {
  const rows = git(root, ["ls-files", "-s", "-z"]).toString().split("\0").filter(Boolean);
  return rows.map((r) => {
    const [mode, sha] = r.slice(0, r.indexOf("\t")).split(" ");
    return { mode, sha, path: r.slice(r.indexOf("\t") + 1) };
  });
}

/** Tracked documents as they sit on disk. */
export function fromWorktree(root: string): { docs: Doc[]; allow: string | null } {
  const paths = git(root, ["ls-files", "-z"]).toString().split("\0").filter((p) => wanted(p) && p !== ALLOW);
  // SECURITY: a link is no document here, as in the index and tree modes, so a hook and the
  // workflow cannot disagree about one. lstat reads the entry itself and never follows it.
  const onDisk = (p: string) => lstatSync(join(root, p), { throwIfNoEntry: false })?.isFile() ?? false;
  const docs = [...new Set(paths)].filter(onDisk).map((p) => ({ path: p, text: readFileSync(join(root, p), "utf8") }));
  // The allow list is read from disk even before its first commit; the hooks read the staged and pushed copies.
  return { docs, allow: onDisk(ALLOW) ? readFileSync(join(root, ALLOW), "utf8") : null };
}

/** Tracked documents as the index holds them. */
export function fromIndex(root: string): { docs: Doc[]; allow: string | null } {
  return split(fromListing(root, indexRows(root)));
}

// SECURITY: a tree is read whether or not it holds this tool. One that renamed or deleted
// the tool would otherwise pass as a tree from before it.
/** Documents one tree holds, with that tree's own allow list. */
export function fromTree(root: string, tree: string): { docs: Doc[]; allow: string | null } {
  const rows = git(root, ["ls-tree", "-r", "-z", tree]).toString().split("\0").filter(Boolean);
  const parsed = rows.map((r) => {
    const [mode, , sha] = r.slice(0, r.indexOf("\t")).split(" ");
    return { mode, sha, path: r.slice(r.indexOf("\t") + 1) };
  });
  return split(fromListing(root, parsed));
}

/** The trees a pre-push ref list names, each once. A deleted ref and a tag on a blob name none. */
export function pushedTips(root: string, stdin: string): { name: string; tree: string }[] {
  const tips: { name: string; tree: string }[] = [];
  for (const line of stdin.split("\n")) {
    const sha = line.trim().split(/\s+/)[1];
    if (!sha || /^0+$/.test(sha)) continue;
    let tree: string;
    try {
      // SECURITY: a commit, a tag on one and a tag on a bare tree all carry files, so each is read by its tree.
      tree = git(root, ["rev-parse", "--verify", "--quiet", `${sha}^{tree}`]).toString().trim();
    } catch {
      // SECURITY: an object git holds that peels to no tree is a blob; one it cannot find is not waved through.
      git(root, ["cat-file", "-e", sha]);
      continue;
    }
    if (!tips.some((t) => t.tree === tree)) tips.push({ name: sha.slice(0, 7), tree });
  }
  return tips;
}

// SECURITY: a finding names its place and its rule, not its words. A workflow log is public and
// outlives the commit that fixes the document; --show prints the sentence for a local read.
function report(label: string, r: Result, show: boolean): number {
  for (const f of r.findings) console.log(`${label}${f.path}:${f.line}: ${f.rule}${show ? `: ${f.text}` : ""}`);
  for (const p of r.problems) console.log(`${label}${p}`);
  const bad = r.findings.length + r.problems.length;
  if (bad) console.error(`exposure-check: ${label}${r.findings.length} statement(s) of live exposure, ${r.problems.length} allow list problem(s). Read them with --show. Move each under internal/, or add an entry with its reason (--entries).`);
  else console.error(`exposure-check: ${label}clean, ${r.docs} document(s), ${r.allowed} allowed.`);
  return bad ? 1 : 0;
}

// *--- Entry Point ---*

if (import.meta.main) {
  const args = Bun.argv.slice(2);
  const noAllow = args.includes("--no-allow");
  const show = args.includes("--show");
  const rest = args.filter((a) => a !== "--no-allow" && a !== "--show");
  const mode = rest[0] ?? "";
  if (!["", "--staged", "--pushed", "--paths", "--entries"].includes(mode) || (mode !== "--paths" && rest.length > 1) || (mode === "--paths" && rest.length < 2)) {
    console.error(USAGE);
    process.exit(2);
  }
  try {
    let code = 0;
    if (mode === "--pushed") {
      for (const tip of pushedTips(ROOT, readFileSync(0, "utf8"))) {
        const src = fromTree(ROOT, tip.tree);
        code = Math.max(code, report(`${tip.name}: `, check(src.docs, noAllow ? null : src.allow), show));
      }
    } else if (mode === "--paths") {
      const docs = rest.slice(1).map((p) => ({ path: p, text: readFileSync(resolve(p), "utf8") }));
      code = report("", check(docs, null), show);
    } else {
      const src = mode === "--staged" ? fromIndex(ROOT) : fromWorktree(ROOT);
      const r = check(src.docs, noAllow || mode === "--entries" ? null : src.allow);
      if (mode === "--entries") {
        const known = new Set(parseAllow(src.allow).entries.map((e) => `${e.path}\0${e.rule}\0${e.sha256}`));
        const fresh = r.findings.filter((f) => !known.has(`${f.path}\0${f.rule}\0${f.sha256}`));
        console.log(JSON.stringify(fresh.map((f) => ({ path: f.path, rule: f.rule, sha256: f.sha256, reason: "" })), null, 2));
        for (const f of fresh) console.error(`${f.path}:${f.line}: ${f.rule}${show ? `: ${f.text}` : ""}`);
      } else code = report("", r, show);
    }
    process.exit(code);
  } catch (e) {
    // SECURITY: fail closed. A listing or a read that failed is not a clean result.
    console.error(`exposure-check: ${(e as Error).message.split("\n")[0]}. Nothing was judged clean.`);
    process.exit(2);
  }
}
