// *****************************************************************************
// *Title: ports.test*
// *Author: Kyle Versluis*
// *Description: Tests the published-ports script on a stub iptables-restore.*
// *****************************************************************************

// *--- Imports ---*

import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// *--- Configuration ---*

const ROOT = resolve(import.meta.dir, "..");
// PORTS_SCRIPT points the suite at a mutated copy, to prove the cases catch each change.
const SCRIPT = process.env.PORTS_SCRIPT ?? join(ROOT, "deploy/soc-recon/systemd/soc-recon-ports.sh");
const UNIT = readFileSync(join(ROOT, "deploy/soc-recon/systemd/soc-recon-ports.service"), "utf8");

// Documentation addresses (RFC 5737), never a real one.
const GOOD = "IF=eth9\nADMIN=192.0.2.10\nAGENTS=198.51.100.0/24 203.0.113.7\n";

const scratch = mkdtempSync(join(tmpdir(), "ports-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let counter = 0;

// *--- Helpers ---*

interface Box {
  conf?: string | null;
  mode?: number;
  link?: boolean;
  owner?: string;
  restoreFails?: boolean;
}

/** Run the script on a stub box and report its output, exit code and what iptables-restore was fed. */
function run(box: Box) {
  const dir = join(scratch, String(counter++));
  const bin = join(dir, "bin");
  mkdirSync(bin, { recursive: true });
  const conf = join(dir, "conf");
  if (box.link) symlinkSync(join(dir, "elsewhere"), conf);
  else if (box.conf !== null) {
    writeFileSync(conf, box.conf ?? GOOD);
    chmodSync(conf, box.mode ?? 0o600);
  }
  const fed = join(dir, "fed");
  writeFileSync(
    join(bin, "iptables-restore"),
    `#!/bin/sh\necho "$*" > '${dir}/args'\ncat > '${fed}'\n${box.restoreFails ? "exit 4" : "exit 0"}\n`,
  );
  chmodSync(join(bin, "iptables-restore"), 0o755);
  const p = Bun.spawnSync(["sh", SCRIPT], {
    env: {
      PORTS_PATH: `${bin}:/usr/bin:/bin`,
      PORTS_CONF: conf,
      PORTS_OWNER: box.owner ?? String(process.getuid!()),
    },
  });
  return {
    code: p.exitCode,
    out: p.stdout.toString().trim(),
    err: p.stderr.toString().trim(),
    fed: existsSync(fed) ? readFileSync(fed, "utf8").trim().split("\n") : null,
    args: existsSync(join(dir, "args")) ? readFileSync(join(dir, "args"), "utf8").trim() : null,
  };
}

// *--- Tests ---*

describe("the rule set", () => {
  const r = run({});
  const fed = r.fed ?? [];

  test("is one commit that replaces only DOCKER-USER", () => {
    expect(r.code).toBe(0);
    expect(r.args).toBe("--noflush");
    expect(fed[0]).toBe("*filter");
    expect(fed[1]).toBe(":DOCKER-USER - [0:0]");
    expect(fed[2]).toBe("-F DOCKER-USER");
    expect(fed.at(-1)).toBe("COMMIT");
    expect(fed.filter((l) => l.startsWith("-") && !l.includes("DOCKER-USER"))).toEqual([]);
  });

  test("lets replies through first and drops the rest of the interface last", () => {
    expect(fed[3]).toBe("-A DOCKER-USER -i eth9 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN");
    expect(fed.at(-2)).toBe("-A DOCKER-USER -i eth9 -j DROP");
  });

  test("opens the dashboard and the API to the admin source only", () => {
    for (const port of ["443", "55000"]) {
      const lines = fed.filter((l) => l.includes(`--ctorigdstport ${port} `));
      expect(lines).toEqual([
        `-A DOCKER-USER -i eth9 -s 192.0.2.10 -p tcp -m conntrack --ctorigdstport ${port} --ctdir ORIGINAL -j RETURN`,
      ]);
    }
  });

  test("opens the agent ports to each agent source and to no admin-only port", () => {
    for (const port of ["1514", "1515"]) {
      const sources = fed.filter((l) => l.includes(`--ctorigdstport ${port} `)).map((l) => l.split(" -s ")[1].split(" ")[0]);
      expect(sources).toEqual(["198.51.100.0/24", "203.0.113.7"]);
    }
  });

  test("names no port but the four, and matches the dialled port, never --dport", () => {
    const ports = fed.flatMap((l) => l.match(/--ctorigdstport (\d+)/)?.[1] ?? []);
    expect([...new Set(ports)].sort()).toEqual(["1514", "1515", "443", "55000"]);
    expect(fed.some((l) => l.includes("--dport"))).toBe(false);
  });

  test("every rule is bound to the interface, so container-to-container traffic is untouched", () => {
    expect(fed.filter((l) => l.startsWith("-A ")).every((l) => l.includes(" -i eth9 "))).toBe(true);
  });

  test("ends on the summary line", () => {
    expect(r.out).toBe("published ports limited on eth9: 1 admin, 2 agent sources");
  });
});

describe("it changes nothing and exits 1 when", () => {
  const untouched = (box: Box, say: RegExp) => {
    const r = run(box);
    expect(r.code).toBe(1);
    expect(r.fed).toBeNull();
    expect(r.err).toMatch(say);
    expect(r.err).toMatch(/chain left as it was/);
  };

  test("the settings file is missing", () => untouched({ conf: null }, /no settings file/));
  test("the settings file is a link", () => untouched({ link: true }, /no settings file/));
  test("the settings file is group-writable", () => untouched({ mode: 0o660 }, /writable by root only/));
  test("the settings file is world-writable", () => untouched({ mode: 0o606 }, /writable by root only/));
  test("the settings file has another owner", () => untouched({ owner: "0" }, /owned by root/));
  test("IF is missing", () => untouched({ conf: GOOD.replace(/^IF=.*\n/, "") }, /IF is missing/));
  test("IF carries a shell character", () => untouched({ conf: GOOD.replace("eth9", "eth9;id") }, /IF is missing/));
  test("ADMIN is missing", () => untouched({ conf: GOOD.replace(/ADMIN=.*\n/, "") }, /ADMIN is missing/));
  test("ADMIN is empty", () => untouched({ conf: GOOD.replace(/ADMIN=.*\n/, "ADMIN=\n") }, /ADMIN is missing/));
  test("ADMIN is a hostname", () => untouched({ conf: GOOD.replace("192.0.2.10", "mac.local") }, /ADMIN is missing/));
  test("AGENTS holds one bad word", () => untouched({ conf: GOOD.replace("203.0.113.7", "anywhere") }, /AGENTS is missing/));
  test("AGENTS carries a rule fragment", () => untouched({ conf: GOOD.replace("203.0.113.7", "-j") }, /AGENTS is missing/));
  test("a prefix length is out of range", () => untouched({ conf: GOOD.replace("/24", "/40") }, /AGENTS is missing/));
});

describe("a failed commit", () => {
  test("is exit 1 with no summary line", () => {
    const r = run({ restoreFails: true });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toMatch(/chain left as it was/);
  });
});

describe("the unit", () => {
  test("follows docker.service and is pulled in by it", () => {
    expect(UNIT).toMatch(/^After=docker\.service$/m);
    expect(UNIT).toMatch(/^WantedBy=docker\.service$/m);
  });
  test("does not stay active, so the next Docker start runs it again", () => {
    expect(UNIT).toMatch(/^Type=oneshot$/m);
    expect(UNIT).not.toMatch(/RemainAfterExit/);
  });
  test("unsets the test overrides and reports a failure", () => {
    expect(UNIT).toMatch(/^UnsetEnvironment=PORTS_PATH PORTS_CONF PORTS_OWNER$/m);
    expect(UNIT).toMatch(/^OnFailure=soc-recon-unit-failed@%n\.service$/m);
  });
});
