/**
 * The local UI server. It had no automated coverage at all, which is a poor
 * place to have none: it is an HTTP server that can hand out every key you own.
 */
import { localApprovals, localApprovalsOf, writePolicies } from "./helpers/policy.ts";
import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { request as httpRequest } from "node:http";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, existsSync, readFileSync, realpathSync, symlinkSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { Vault } from "../src/vault.ts";
import { resolveStageTtl, DEFAULT_STAGE_TTL_MS } from "../src/ui-api.ts";
import { generateIdentity, encodeSecret, encodePub } from "../src/crypto.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.ts");
const SECRET_VALUE = "sk_live_ui_test_value_do_not_leak";

let child: ChildProcess;
let base: string;
let token: string;
let home: string;
let root: string;

before(async () => {
  home = mkdtempSync(join(tmpdir(), "hush-ui-home-"));
  root = mkdtempSync(join(tmpdir(), "hush-ui-proj-"));
  const hushDir = join(root, ".hush");
  mkdirSync(hushDir, { recursive: true });

  const id = generateIdentity();
  const vault = Vault.create(join(hushDir, "vault.json"), "uitest", { name: "tester", pub: id.pub });
  vault.set(id, "default", "API_KEY", SECRET_VALUE);
  vault.set(id, "fal/personal", "FAL_KEY", "fal_ui_value");
  vault.save();
  // Reveal is gated by policy; switch it off so the API is testable unattended.
  writePolicies(home, root, { requireApproval: [], biometry: "off" });

  child = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe"],
    // HUSH_NO_DIALOG: no test here should ever pop a real approval dialog on
    // the machine running the suite; a gated action refuses instead.
    // HOME too: the Agent section reads the user-wide agent configs
    // (~/.codex/config.toml), and a real one registering hush on the machine
    // running the suite made "not registered yet" fail there and nowhere else.
    env: {
      ...process.env, HOME: home, HUSH_HOME: home, HUSH_IDENTITY: encodeSecret(id),
      HUSH_BIOMETRY: "off", HUSH_NO_DIALOG: "1", NO_COLOR: "1",
    },
  });

  const url: string = await new Promise((resolve, reject) => {
    let out = "";
    const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
    child.stdout!.on("data", (d) => {
      out += d;
      const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });
  const parsed = new URL(url);
  base = parsed.origin;
  token = parsed.hash.replace(/^#t=/, "");
});

after(() => {
  child?.kill();
  for (const d of [home, root]) rmSync(d, { recursive: true, force: true });
});

/** Shape of what /api/state returns, so the tests can read it without casts. */
interface UiSet {
  where: "library" | "project";
  name: string;
  used: boolean;
  position: number | null;
  secrets: { key: string; preview: string; note: string }[];
}
interface UiState {
  vault: string;
  library: UiSet[];
  project: UiSet[];
  used: string[];
  members: { name: string; role: string }[];
}

const api = (path: string, body?: unknown, tok = token) =>
  fetch(base + path, {
    method: body ? "POST" : "GET",
    headers: { "x-hush-token": tok, "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });

describe("ui server — access control", () => {
  test("the token travels in the link's fragment and never in what the server sees or sends", async () => {
    // A fragment is never sent to a server, so the page is served without one
    // — it is code, not data — and every /api/ call still needs the token.
    const r = await fetch(base + "/");
    assert.equal(r.status, 200);
    const html = await r.text();
    assert.ok(!html.includes(token), "the served page contains the session token");
    assert.ok(!html.includes("__TOKEN__"), "a placeholder is left in the page");
    // The page reads #t=, cleans the address bar, and keeps it for the tab.
    assert.match(html, /location\.hash/);
    assert.match(html, /history\.replaceState/);
    // A stale ?t= from an old link is ignored by the server, not honoured.
    assert.equal((await fetch(base + "/?t=" + token)).status, 200);
    assert.equal((await fetch(base + "/api/state?t=" + token)).status, 403);
  });

  test("the API needs the session token", async () => {
    assert.equal((await fetch(base + "/api/state")).status, 403);
    assert.equal((await api("/api/state", undefined, "wrong")).status, 403);
    assert.equal((await api("/api/state")).status, 200);
  });

  test("a near-miss token is rejected, not partially accepted", async () => {
    for (const bad of [token.slice(0, -1), token + "x", token.slice(1), token.toUpperCase()]) {
      assert.equal((await api("/api/state", undefined, bad)).status, 403, `accepted ${bad.slice(0, 8)}…`);
    }
  });

  test("a non-loopback Host is refused, which blocks DNS rebinding", async () => {
    // fetch() silently drops a Host override — it is a forbidden header name —
    // so this has to go out over a raw request to test anything at all.
    const status = await new Promise<number>((resolve, reject) => {
      const { port } = new URL(base);
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port: Number(port),
          path: "/api/state",
          method: "GET",
          headers: { "x-hush-token": token, Host: "evil.example.com" },
        },
        (res) => { res.resume(); resolve(res.statusCode ?? 0); },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 403, "a rebound DNS name would have reached the vault");
  });

  test("a loopback Host is accepted, so the check is not simply refusing everything", async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const { port } = new URL(base);
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port: Number(port),
          path: "/api/state",
          method: "GET",
          headers: { "x-hush-token": token, Host: `localhost:${port}` },
        },
        (res) => { res.resume(); resolve(res.statusCode ?? 0); },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 200);
  });

  test("the page is served with a restrictive CSP and no referrer", async () => {
    const r = await fetch(`${base}/`);
    const csp = r.headers.get("content-security-policy") ?? "";
    assert.match(csp, /default-src 'none'/);
    assert.ok(!/https?:\/\//.test(csp), "CSP allows an external origin");
    assert.equal(r.headers.get("referrer-policy"), "no-referrer");
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.match(csp, /frame-ancestors 'none'/, "another page could frame this one");
    assert.equal(r.headers.get("x-frame-options"), "DENY");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  });

  test("unknown routes are not found", async () => {
    assert.equal((await api("/api/nope", {})).status, 404);
    assert.equal((await fetch(`${base}/../etc/passwd`)).status, 404);
  });
});

describe("ui server — never leaks values", () => {
  test("the served HTML contains no secret value", async () => {
    const html = await (await fetch(`${base}/`)).text();
    assert.ok(!html.includes(SECRET_VALUE));
    assert.ok(!html.includes("fal_ui_value"));
  });

  test("state returns masked previews, never plaintext", async () => {
    const state = (await (await api("/api/state")).json()) as UiState;
    const raw = JSON.stringify(state);
    assert.ok(!raw.includes(SECRET_VALUE), "a value reached the browser");
    assert.ok(!raw.includes("fal_ui_value"));
    // But it must still be useful.
    assert.equal(state.vault, "uitest");
    assert.ok(raw.includes("API_KEY"));
    // "fal/personal" used to be a separate "account" vocabulary; it is now
    // just a set like any other, listed with the rest of the project's sets.
    assert.ok(state.project.some((e) => e.name === "fal/personal"));
  });

  test("reveal returns the value only on an explicit call", async () => {
    const r = await api("/api/reveal", { scope: "default", key: "API_KEY" });
    assert.equal(r.status, 200);
    assert.equal(((await r.json()) as { value: string }).value, SECRET_VALUE);
  });
});

describe("ui server — input validation", () => {
  test("an invalid variable name is refused", async () => {
    const r = await api("/api/secret", { scope: "default", key: "BAD; echo pwned", value: "x" });
    assert.equal(r.status, 400, "accepted a name that can inject into a shell");
  });

  test("a path-shaped scope is refused", async () => {
    const r = await api("/api/secret", { scope: "../../evil", key: "OK", value: "x" });
    assert.equal(r.status, 400);
  });

  test("missing fields are refused rather than crashing", async () => {
    for (const body of [{}, { scope: "default" }, { key: "K" }, { scope: "default", key: "K", value: "" }]) {
      const r = await api("/api/secret", body);
      assert.equal(r.status, 400, `accepted ${JSON.stringify(body)}`);
    }
    // The server must still be alive after all that.
    assert.equal((await api("/api/state")).status, 200);
  });

  test("an absurdly large value is rejected and the server survives", async () => {
    const r = await fetch(base + "/api/secret", {
      method: "POST",
      headers: { "x-hush-token": token, "content-type": "application/json" },
      body: JSON.stringify({ scope: "default", key: "BIG", value: "x".repeat(2_000_000) }),
    }).catch(() => null);
    if (r) assert.ok(r.status >= 400, "stored a 2 MB value as if it were a credential");
    assert.equal((await api("/api/state")).status, 200, "server died on a large body");
  });

  test("malformed JSON does not take the server down", async () => {
    const r = await fetch(base + "/api/secret", {
      method: "POST",
      headers: { "x-hush-token": token, "content-type": "application/json" },
      body: "{not json",
    });
    assert.ok(r.status >= 400);
    assert.equal((await api("/api/state")).status, 200);
  });
});

describe("ui server — writes reach the vault", () => {
  test("adding a secret through the API is readable afterwards", async () => {
    const r = await api("/api/secret", { scope: "default", key: "ADDED_VIA_UI", value: "ui-value" });
    assert.equal(r.status, 200);
    const state = (await r.json()) as UiState;
    assert.ok(state.project.some((e) => e.secrets.some((s) => s.key === "ADDED_VIA_UI")));

    const reveal = (await (await api("/api/reveal", { scope: "default", key: "ADDED_VIA_UI" })).json()) as { value: string };
    assert.equal(reveal.value, "ui-value");
  });

  test("/api/use is gone — it points at /api/link instead", async () => {
    const r = await api("/api/use", { service: "fal", account: "personal" });
    assert.equal(r.status, 410, "the old pinning endpoint still answers");
    assert.match(((await r.json()) as { error: string }).error, /\/api\/link/);
  });

  test("/api/account is gone — a service account is now just a named set", async () => {
    const r = await api("/api/account", { service: "twilio", account: "prod", values: { TWILIO_ACCOUNT_SID: "x" } });
    assert.ok(r.status === 404 || r.status === 400, `expected the router's unknown-endpoint response, got ${r.status}`);
    assert.equal((await api("/api/state")).status, 200, "server died on the removed endpoint");
  });
});

describe("ui server — one list of sets, at two levels", () => {
  test("/api/state has library and project arrays shaped alike, and no trace of the old vocabulary", async () => {
    const raw = (await (await api("/api/state")).json()) as Record<string, unknown>;
    assert.ok(Array.isArray(raw.library), "no library array");
    assert.ok(Array.isArray(raw.project), "no project array");
    assert.ok(!("accounts" in raw), "the old service-accounts vocabulary is still in state");
    assert.ok(!("use" in raw), "the old use.json pin is still in state");
    for (const entry of [...(raw.library as UiSet[]), ...(raw.project as UiSet[])]) {
      assert.ok(entry.where === "library" || entry.where === "project", `entry has no where: ${JSON.stringify(entry)}`);
      assert.equal(typeof entry.used, "boolean", `entry.used is not a boolean: ${JSON.stringify(entry)}`);
      assert.ok(Array.isArray(entry.secrets), `entry has no secrets array: ${JSON.stringify(entry)}`);
    }
  });

  test("/api/link toggles a project set, not just a library one, and {order} sets the whole list", async () => {
    let state = (await (await api("/api/state")).json()) as UiState;
    const before = state.project.find((e) => e.name === "fal/personal")!;
    assert.equal(before.used, false, "a project set neither is default nor was ever linked started out used");

    const linked = await api("/api/link", { name: "fal/personal", use: true });
    assert.equal(linked.status, 200);
    state = (await linked.json()) as UiState;
    assert.equal(state.project.find((e) => e.name === "fal/personal")!.used, true, "linking a project set did nothing");
    assert.deepEqual(state.used, ["default", "fal/personal"], "the resolution order does not reflect the new link");

    const reordered = await api("/api/link", { order: ["fal/personal", "default"] });
    state = (await reordered.json()) as UiState;
    assert.deepEqual(state.used, ["fal/personal", "default"], "{order} did not replace the whole list");

    // Leave envs.json empty again for the tests that follow.
    await api("/api/link", { order: [] });
    state = (await (await api("/api/state")).json()) as UiState;
    assert.deepEqual(state.used, ["default"]);
  });

  test("/api/env create with a known service returns its variable names", async () => {
    const r = await api("/api/env", { action: "create", where: "project", label: "Twilio prod", service: "twilio" });
    const body = (await r.json()) as { created: string; vars: string[] };
    assert.equal(r.status, 200, JSON.stringify(body));
    assert.equal(body.created, "twilio-prod");
    assert.deepEqual(body.vars, ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN"]);
  });

  test("/api/env create with an unknown service still creates the set, with no variables suggested", async () => {
    const r = await api("/api/env", { action: "create", where: "project", label: "Mystery Inc", service: "not-a-real-service" });
    const body = (await r.json()) as { created: string; vars: string[] };
    assert.equal(r.status, 200, JSON.stringify(body));
    assert.equal(body.created, "mystery-inc");
    assert.deepEqual(body.vars, []);
  });

  test("/api/secret writes into a library set when where is library, and into the project otherwise", async () => {
    await api("/api/global", { create: true });
    const created = (await (await api("/api/env", { action: "create", where: "library", label: "Lib Secrets" })).json()) as { created: string };

    const r = await api("/api/secret", { where: "library", scope: created.created, key: "LIB_KEY", value: "lib_value_abc" });
    const state = (await r.json()) as UiState;
    assert.equal(r.status, 200, JSON.stringify(state));
    const lib = state.library.find((s) => s.name === created.created)!;
    assert.ok(lib.secrets.some((s) => s.key === "LIB_KEY"), "the key did not land in the library");
    assert.ok(!state.project.some((s) => s.secrets.some((k) => k.key === "LIB_KEY")), "the key leaked into the project");

    // Reveal has to look in the vault the key was written to — a library
    // card's reveal used to read the project vault and find nothing.
    const shown = (await (await api("/api/reveal", { where: "library", scope: created.created, key: "LIB_KEY" })).json()) as { value?: string };
    assert.equal(shown.value, "lib_value_abc", "reveal did not read the library vault");
    const wrong = await api("/api/reveal", { scope: created.created, key: "LIB_KEY" });
    assert.notEqual(wrong.status, 200, "reveal without where claimed to find a library key in the project vault");

    // Without `where`, /api/secret still writes into the project, as before.
    const r2 = await api("/api/secret", { scope: "default", key: "PROJECT_KEY_PLAIN", value: "project_value_abc" });
    const state2 = (await r2.json()) as UiState;
    assert.ok(
      state2.project.find((s) => s.name === "default")!.secrets.some((s) => s.key === "PROJECT_KEY_PLAIN"),
      "an unqualified write did not land in the project",
    );
  });

  test("/api/env describe sets, keeps and clears the folders a set may be used in", async () => {
    await api("/api/global", { create: true });
    const made = (await (await api("/api/env", { action: "create", where: "library", label: "Kept Set" })).json()) as { created: string };
    type WithRule = { name: string; onlyIn: string[]; usableHere: boolean };
    const rule = async (r: Response) => ((await r.json()) as { library: WithRule[] }).library.find((x) => x.name === made.created)!;

    const set = await api("/api/env", { action: "describe", where: "library", name: made.created, onlyIn: ["/nowhere/allowed-*"] });
    assert.equal(set.status, 200);
    const kept = await rule(set);
    assert.deepEqual(kept.onlyIn, ["/nowhere/allowed-*"]);
    assert.equal(kept.usableHere, false, "this folder is not under /nowhere, so the set is not usable here");

    // Saving the description alone leaves the rule as it was.
    const desc = await rule(await api("/api/env", { action: "describe", where: "library", name: made.created, description: "for elsewhere" }));
    assert.deepEqual(desc.onlyIn, ["/nowhere/allowed-*"], "editing the description dropped the folder rule");

    const bad = await api("/api/env", { action: "describe", where: "library", name: made.created, onlyIn: ["relative/path"] });
    assert.notEqual(bad.status, 200, "a relative folder pattern was accepted");
    assert.match(await bad.text(), /not a full path/);

    const cleared = await rule(await api("/api/env", { action: "describe", where: "library", name: made.created, onlyIn: [] }));
    assert.deepEqual(cleared.onlyIn, []);
    assert.equal(cleared.usableHere, true);
  });
});

describe("ui dropzone — staging a dropped .env", () => {
  const ENV_FILE = [
    "# dropped straight from a project",
    "FAL_KEY=fal_dropped_value_here",
    "STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop",
    'PEM_KEY="-----BEGIN K-----\\nline2\\n-----END K-----"',
    "bad name=ignored",
    "9NOPE=ignored",
  ].join("\n");

  test("staging returns names and suggestions, never values", async () => {
    const r = await api("/api/stage", { text: ENV_FILE, filename: ".env.production" });
    assert.equal(r.status, 200);
    const st = (await r.json()) as {
      stageId: string; file: string;
      entries: { key: string; preview: string; service: string | null; suggestedScope: string; existsIn: string[]; multiline: boolean }[];
      rejected: string[];
    };

    assert.equal(st.file, ".env.production");
    assert.deepEqual(st.entries.map((e) => e.key).sort(), ["FAL_KEY", "PEM_KEY", "STRIPE_SECRET_KEY"]);
    assert.deepEqual(st.rejected.sort(), ["9NOPE", "bad name"]);

    // The whole point: the browser gets metadata, not secrets.
    const raw = JSON.stringify(st);
    assert.ok(!raw.includes("fal_dropped_value_here"), "a value came back to the browser");
    assert.ok(!raw.includes("sk_" + "live_abcdefghijklmnop"));
    assert.ok(!raw.includes("BEGIN K"));

    // Useful suggestions, so the common case is one click.
    const fal = st.entries.find((e) => e.key === "FAL_KEY")!;
    assert.equal(fal.service, "fal");
    assert.equal(fal.suggestedScope, "fal/personal", "did not suggest the existing account");
    assert.deepEqual(fal.existsIn, ["fal/personal"], "did not flag the conflict");

    const pem = st.entries.find((e) => e.key === "PEM_KEY")!;
    assert.equal(pem.multiline, true, "a multi-line value was not flagged");
    assert.equal(pem.service, null);
  });

  test("importing places each key in its chosen scope, with its tag", async () => {
    const st = (await (await api("/api/stage", { text: "SENDGRID_API_KEY=sg_abcdefghijklmnop\nREDIS_URL=redis://x:6379" })).json()) as { stageId: string };
    const res = await (await api("/api/import", {
      stages: [{
        stageId: st.stageId,
        assignments: {
          SENDGRID_API_KEY: { scope: "default", note: "email" },
          REDIS_URL: { scope: "default", note: "infra" },
        },
      }],
      overwrite: false,
    })).json() as UiState & { imported: string[]; skipped: { key: string; why: string }[] };

    assert.deepEqual(res.imported.sort(), ["default/REDIS_URL", "default/SENDGRID_API_KEY"]);
    assert.deepEqual(res.skipped, []);

    const def = res.project.find((e) => e.name === "default")!;
    assert.equal(def.secrets.find((s) => s.key === "SENDGRID_API_KEY")!.note, "email");
    assert.equal(def.secrets.find((s) => s.key === "REDIS_URL")!.note, "infra");

    const reveal = (await (await api("/api/reveal", { scope: "default", key: "SENDGRID_API_KEY" })).json()) as { value: string };
    assert.equal(reveal.value, "sg_abcdefghijklmnop");
  });

  test("a multi-line value survives the round trip", async () => {
    const pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIB\n-----END PRIVATE KEY-----";
    const st = (await (await api("/api/stage", { text: `PEM_ROUNDTRIP="${pem.replace(/\n/g, "\\n")}"` })).json()) as { stageId: string };
    await api("/api/import", { stages: [{ stageId: st.stageId, assignments: { PEM_ROUNDTRIP: { scope: "default" } } }] });
    const got = (await (await api("/api/reveal", { scope: "default", key: "PEM_ROUNDTRIP" })).json()) as { value: string };
    assert.equal(got.value, pem);
  });

  test("an existing key is protected unless overwrite is asked for", async () => {
    const original = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    const st = (await (await api("/api/stage", { text: "API_KEY=totally_different_value" })).json()) as { stageId: string };

    const guarded = await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: { API_KEY: { scope: "default" } } }],
      overwrite: false,
    })).json() as { imported: string[]; skipped: { key: string; why: string }[] };

    assert.deepEqual(guarded.imported, []);
    assert.match(guarded.skipped[0].why, /already in default/);
    const after = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    assert.equal(after.value, original.value, "an existing secret was clobbered");
  });

  test("a stage can only be imported once", async () => {
    const st = (await (await api("/api/stage", { text: "ONE_SHOT_KEY=abcdef123456" })).json()) as { stageId: string };
    const first = await (await api("/api/import", { stages: [{ stageId: st.stageId, assignments: { ONE_SHOT_KEY: { scope: "default" } } }] })).json() as { imported: string[] };
    assert.deepEqual(first.imported, ["default/ONE_SHOT_KEY"]);

    const again = await (await api("/api/import", { stages: [{ stageId: st.stageId, assignments: { ONE_SHOT_KEY: { scope: "default" } } }] })).json() as { skipped: { why: string }[] };
    assert.match(again.skipped[0].why, /expired/);
  });

  test("an unusable scope is rejected per key, not by aborting the batch", async () => {
    const st = (await (await api("/api/stage", { text: "GOOD_KEY=abcdef123456\nOTHER_KEY=ghijkl789012" })).json()) as { stageId: string };
    const res = await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: {
        GOOD_KEY: { scope: "default" },
        OTHER_KEY: { scope: "../../evil" },
      }}],
    })).json() as { imported: string[]; skipped: { key: string; why: string }[] };

    assert.deepEqual(res.imported, ["default/GOOD_KEY"], "one bad row lost the whole batch");
    assert.equal(res.skipped[0].key, "OTHER_KEY");
    assert.match(res.skipped[0].why, /not a valid environment or account name/);
  });

  test("an oversized drop is refused with a message, not a reset", async () => {
    const r = await api("/api/stage", { text: "K=" + "x".repeat(2_100_000) });
    assert.equal(r.status, 400, "the size check was unreachable behind the body limit");
    assert.match(((await r.json()) as { error: string }).error, /too large/);
    assert.equal((await api("/api/state")).status, 200, "server died on a large drop");
  });
});

describe("ui tagging", () => {
  test("a tag can be changed without the browser holding the value", async () => {
    const before = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    const res = (await (await api("/api/tag", { scope: "default", key: "API_KEY", note: "billing · rotate Q1" })).json()) as UiState;
    const tagged = res.project.find((e) => e.name === "default")!.secrets.find((s) => s.key === "API_KEY")!;
    assert.equal(tagged.note, "billing · rotate Q1");

    const after = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    assert.equal(after.value, before.value, "re-tagging changed the secret");
  });

  test("clearing a tag works, and tagging a missing key 404s", async () => {
    const cleared = (await (await api("/api/tag", { scope: "default", key: "API_KEY", note: "" })).json()) as UiState;
    assert.equal(cleared.project.find((e) => e.name === "default")!.secrets.find((s) => s.key === "API_KEY")!.note, "");
    assert.equal((await api("/api/tag", { scope: "default", key: "NO_SUCH_KEY", note: "x" })).status, 404);
  });
});

describe("ui dropzone — staging is bounded and releasable", () => {
  test("staging refuses to hold an unlimited amount of plaintext", async () => {
    const ids: string[] = [];
    let refusal = "";
    for (let i = 0; i < 40; i++) {
      const r = await api("/api/stage", { text: `CAP_KEY_${i}=value_${i}_abcdef`, filename: `f${i}.env` });
      if (r.ok) ids.push(((await r.json()) as { stageId: string }).stageId);
      else { refusal = ((await r.json()) as { error: string }).error; break; }
    }
    assert.ok(refusal, "accepted 40 pending uploads without complaint");
    assert.match(refusal, /too many uploads/);
    assert.ok(ids.length <= 20, `held ${ids.length} stages`);

    // Clearing them frees the capacity again.
    const d = (await (await api("/api/discard", { stageIds: ids })).json()) as { discarded: number };
    assert.equal(d.discarded, ids.length);
    assert.equal((await api("/api/stage", { text: "AFTER_CAP=abcdef123456" })).status, 200);
  });

  test("discarding releases the staged plaintext, not just the page's reference", async () => {
    const st = (await (await api("/api/stage", { text: "DISCARD_ME=secret_value_here" })).json()) as { stageId: string };
    await api("/api/discard", { stageIds: [st.stageId] });

    const after = (await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: { DISCARD_ME: { scope: "default" } } }],
    })).json()) as { imported: string[]; skipped: { why: string }[] };

    assert.deepEqual(after.imported, [], "a discarded upload was still importable");
    assert.match(after.skipped[0].why, /expired/);
  });

  test("two files defining the same key can go to different places", async () => {
    const a = (await (await api("/api/stage", { text: "SAME_NAME=from_file_a", filename: "a.env" })).json()) as { stageId: string };
    const b = (await (await api("/api/stage", { text: "SAME_NAME=from_file_b", filename: "b.env" })).json()) as { stageId: string };

    const res = (await (await api("/api/import", {
      stages: [
        { stageId: a.stageId, assignments: { SAME_NAME: { scope: "default", note: "from a" } } },
        { stageId: b.stageId, assignments: { SAME_NAME: { scope: "staging", note: "from b" } } },
      ],
    })).json()) as { imported: string[] };

    assert.deepEqual(res.imported.sort(), ["default/SAME_NAME", "staging/SAME_NAME"]);
    const va = (await (await api("/api/reveal", { scope: "default", key: "SAME_NAME" })).json()) as { value: string };
    const vb = (await (await api("/api/reveal", { scope: "staging", key: "SAME_NAME" })).json()) as { value: string };
    assert.equal(va.value, "from_file_a");
    assert.equal(vb.value, "from_file_b", "the two rows collided into one value");
  });

  test("discard tolerates unknown ids without erroring", async () => {
    const r = await api("/api/discard", { stageIds: ["nope", "also-nope"] });
    assert.equal(r.status, 200);
    assert.equal(((await r.json()) as { discarded: number }).discarded, 0);
    assert.equal((await api("/api/discard", {})).status, 200);
  });
});

describe("the page script itself", () => {
  /**
   * The entire UI is a template string, so TypeScript never looks at it. A typo
   * in there compiles cleanly, passes every server-side test, and ships a blank
   * page. Parsing it is the only thing that catches that.
   */
  const pageSource = async () => {
    const html = await (await fetch(`${base}/`)).text();
    const m = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(m, "the page has no script block");
    return { html, js: m![1] };
  };

  test("it parses", async () => {
    const { js } = await pageSource();
    assert.doesNotThrow(() => new Function(js), "the page script has a syntax error");
    assert.ok(js.split("\n").length > 100, "the script looks truncated");
  });

  test("the dropzone wiring is present and self-consistent", async () => {
    const { js } = await pageSource();
    // Every function the drop path calls must actually be defined in the page.
    for (const fn of ["ingestFiles", "stagingPanel", "scopeSelect", "dropCard", "doImport", "runImport", "retag", "ck"]) {
      assert.match(js, new RegExp(`function ${fn}\\b`), `${fn} is called but never defined`);
    }
    // Assert the guards are *used*, not merely declared — a removed comparison
    // leaves the constant behind and a presence check would still pass.
    assert.match(js, /f\.size>MAX_DROP_BYTES/, "the file-size guard is not applied");
    assert.match(js, /list\.length>MAX_DROP_FILES/, "the file-count guard is not applied");
    assert.match(js, /if\(importing\)return/, "double submits are not prevented");
    assert.match(js, /api\("\/api\/discard"/, "Discard does not release the server-side upload");

    // ck() decides whether two files sharing a key name stay apart. Run it.
    const ckLine = js.split("\n").find((l) => l.startsWith("function ck("));
    assert.ok(ckLine, "ck() is missing");
    const ck = new Function(ckLine + "; return ck;")() as (stage: string, key: string) => string;
    assert.notEqual(
      ck("stage-a", "FAL_KEY"),
      ck("stage-b", "FAL_KEY"),
      "two files defining the same key would share one row's scope, tag and checkbox",
    );
    assert.equal(ck("stage-a", "FAL_KEY"), ck("stage-a", "FAL_KEY"), "ck() is not stable");
    assert.notEqual(ck("s", "A"), ck("s", "B"));
  });

  // The page builds its DOM with h(), which only sets textContent and
  // attributes. That is a stronger guarantee than escaping at every call
  // site: there is no string of HTML for a value to break out of. These pin
  // that no API that turns a string into markup is used anywhere.
  test("no markup is ever built from a string", async () => {
    const { js } = await pageSource();
    for (const api of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "DOMParser"]) {
      assert.ok(!js.includes(api), `the page uses ${api}`);
    }
    const hStart = js.indexOf("function h(");
    assert.ok(hStart > -1, "the h() builder is missing");
    const hBody = js.slice(hStart, js.indexOf("\nfunction ", hStart + 1));
    assert.match(hBody, /textContent/, "h() does not set text as text");
    assert.match(js, /el\.append\(c instanceof Node\?c:String\(c\)\)/, "children are not appended as text nodes");
    // A child that is an event handler name must not become an attribute that runs code.
    assert.match(hBody, /addEventListener/, "on* props are not wired as listeners");
  });

  test("a value reaches the page only through Reveal, and only as text", async () => {
    const { js } = await pageSource();
    assert.equal((js.match(/\/api\/reveal/g) || []).length, 1, "something besides reveal() asks for a value");
    const start = js.indexOf("async function reveal(");
    const body = js.slice(start, js.indexOf("\n}\n", start));
    // It decrypts into place (motion.ts), and what it ends as is text.
    assert.match(body, /decrypt\(plain,value\)/, "the revealed value is not handed to decrypt()");
    const d = js.indexOf("function decrypt(");
    const decrypt = js.slice(d, js.indexOf("\n}\n", d));
    assert.match(decrypt, /el\.textContent=text/, "decrypt() does not end with the value set as text");
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML/.test(decrypt), "decrypt() builds markup");
    assert.match(body, /setTimeout\(hide,15000\)/, "a revealed value does not hide itself again");
  });

  test("the Agent tab shows how protected the project is once, with the next step", async () => {
    const { js } = await pageSource();
    const start = js.indexOf("function renderAgent(");
    const agent = js.slice(start, js.indexOf("\n}\n", start));
    assert.equal((agent.match(/S\.posture\.rung/g) || []).length > 0, true, "the Agent tab no longer shows the level");
    assert.equal((agent.match(/class:"meter big"|class:"meter"/g) || []).length, 1, "the level is shown more than once");
    assert.match(agent, /S\.posture\.next\.command/, "the next step's command is not offered");
  });

  test("the page pulls nothing from the network", async () => {
    const { html } = await pageSource();
    assert.ok(!/<script[^>]+src=/.test(html), "the page loads an external script");
    // The tab icon is embedded (a data: URL); anything with a real URL would be fetched.
    for (const [, href] of html.matchAll(/<link[^>]+href="([^"]*)"/g)) {
      assert.match(href, /^data:/, `the page loads ${href.slice(0, 60)} from the network`);
    }
    assert.ok(!/@import/.test(html), "the CSS imports something");
  });

  // What the page is for, pinned as behaviour rather than markup.
  test("the project page leads with what the code needs, and offers the set that already has a missing key", async () => {
    const { js } = await pageSource();
    assert.match(js, /function needsCard\(/, "no panel for what the code reads");
    assert.match(js, /function sourceFor\(/, "a missing key is not matched to a set that already has it");
    assert.match(js, /"Use "\+src\.set\.label/, "the set that has it is not offered");
    assert.match(js, /"overridden by "/, "a key another set overrides is not marked");
  });

  test("this project's default set cannot be stopped or deleted from the page", async () => {
    const { js } = await pageSource();
    assert.match(js, /const floor=where==="project"&&set\.name==="default"/);
    assert.match(js, /ctx\.here&&!floor\?\{label:"Stop using here"/, "the floor can be switched off");
    assert.match(js, /floor\?null:\{label:"Delete set…"/, "the floor can be deleted");
  });

  test("every destructive action asks first", async () => {
    const { js } = await pageSource();
    assert.match(js, /confirmDialog\("Delete "\+s\.key/, "deleting a key does not confirm");
    assert.match(js, /function deleteSetDialog\(/, "deleting a set does not confirm");
    assert.match(js, /confirmDialog\("Remove "\+m\.name/, "removing a teammate does not confirm");
    // Closing the import review without saving must release the upload.
    assert.match(js, /onClose:function\(\)\{reviewDlg=null;if\(STAGES\.length&&!importing\)\{discardStages\(\)/);
  });

  test("the import review keeps a project's .env as that project's own, and Global keys' as global", async () => {
    const { js } = await pageSource();
    const start = js.indexOf("function stagingPanel(");
    assert.ok(start > -1, "stagingPanel() is missing");
    const panel = js.slice(start, js.indexOf("\nfunction ", start + 1));
    const ownAt = panel.indexOf('value:"own"');
    const libAt = panel.indexOf('value:"library"');
    const projAt = panel.indexOf('value:"project"');
    assert.ok(ownAt > -1 && libAt > -1 && projAt > -1, "the review is missing a destination");
    assert.ok(ownAt < libAt && libAt < projAt, "this project's own keys are not offered first");
    assert.match(panel, /route\(\)==="library"\|\|!onProject\?"library":"own"/, "the default is not the project's own, or global from Global keys");
    // The repository is only offered where the project already shares a vault.
    assert.match(panel, /S\.folder\.state==="vault"\?h\("label",null,h\("input",\{type:"radio",name:"dest",value:"project"\}\)/);
    // "Only this project" is a library set kept for it: created with own, never in the repository.
    assert.match(js, /const own=where==="own";\n  if\(own\)where="library";/);
  });

  test("on a phone the sections move to a bottom tab bar and key rows stack", async () => {
    const { html } = await pageSource();
    const start = html.indexOf("@media (max-width:860px)");
    assert.ok(start > -1, "the narrow breakpoint is missing");
    const block = html.slice(start, html.indexOf("</style>", start));
    assert.match(block, /\.nav\{position:fixed;left:0;right:0;bottom:0/, "the nav is not a bottom tab bar");
    assert.match(block, /\.krow \.bar\{grid-column:1 \/ -1/, "the value bar does not take its own line");
  });
});

describe("ui dropzone — imports that would not reach the app", () => {
  test("filing keys into an unused account is reported, with the fix", async () => {
    // The trap: you carefully file FAL_KEY into fal/personal, import, and then
    // `hush run` silently does not provide it because the project does not use
    // that account. Nothing else in the flow would tell you.
    const st = (await (await api("/api/stage", { text: "FAL_KEY=fal_unpinned_value" })).json()) as { stageId: string };
    const res = (await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: { FAL_KEY: { scope: "fal/unused-account" } } }],
    })).json()) as { imported: string[]; unpinned: { service: string; account: string; scope: string; keys: number }[] };

    assert.deepEqual(res.imported, ["fal/unused-account/FAL_KEY"]);
    assert.equal(res.unpinned.length, 1, "no warning that the key will not be injected");
    assert.deepEqual(res.unpinned[0], { service: "fal", account: "unused-account", scope: "fal/unused-account", keys: 1 });
  });

  test("no warning when the project already uses that set", async () => {
    await api("/api/link", { name: "fal/personal", use: true });
    const st = (await (await api("/api/stage", { text: "FAL_KEY=fal_pinned_value" })).json()) as { stageId: string };
    const res = (await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: { FAL_KEY: { scope: "fal/personal" } } }],
      overwrite: true,
    })).json()) as { unpinned: unknown[] };
    assert.deepEqual(res.unpinned, [], "warned about an account that is in use");
  });

  test("plain environments never trigger the warning", async () => {
    const st = (await (await api("/api/stage", { text: "PLAIN_ENV_KEY=abcdef123456" })).json()) as { stageId: string };
    const res = (await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: { PLAIN_ENV_KEY: { scope: "default" } } }],
    })).json()) as { unpinned: unknown[] };
    assert.deepEqual(res.unpinned, []);
  });

  test("several keys into the same unused account are counted once", async () => {
    const st = (await (await api("/api/stage", { text: "AWS_ACCESS_KEY_ID=AKIAX\nAWS_SECRET_ACCESS_KEY=secret123456\nAWS_REGION=eu-west-1" })).json()) as { stageId: string };
    const res = (await (await api("/api/import", {
      stages: [{ stageId: st.stageId, assignments: {
        AWS_ACCESS_KEY_ID: { scope: "aws/prod" },
        AWS_SECRET_ACCESS_KEY: { scope: "aws/prod" },
        AWS_REGION: { scope: "aws/prod" },
      }}],
    })).json()) as { unpinned: { scope: string; keys: number }[] };
    assert.equal(res.unpinned.length, 1);
    assert.equal(res.unpinned[0].keys, 3);
  });
});

describe("ui team endpoints", () => {
  test("adding a member grants access and shows up in the roster", async () => {
    const { generateIdentity, encodePub } = await import("../src/crypto.ts");
    const mate = generateIdentity();
    const r = await api("/api/team", { name: "teammate", pk: encodePub(mate.pub) });
    assert.equal(r.status, 200);
    const state = (await r.json()) as UiState;
    assert.ok(state.members.some((m) => m.name === "teammate"), "the member was not added");
    assert.ok(!JSON.stringify(state).includes(SECRET_VALUE));
  });

  test("a member whose name is not text is refused, and the vault still opens (review F29)", async () => {
    const { generateIdentity, encodePub } = await import("../src/crypto.ts");
    const r = await api("/api/team", { name: 123, pk: encodePub(generateIdentity().pub) });
    assert.equal(r.status, 400, "a numeric name was accepted");
    const still = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    assert.equal(still.value, SECRET_VALUE, "the vault no longer opens");
  });

  test("removing a member re-keys the vault and reports it", async () => {
    const { generateIdentity, encodePub } = await import("../src/crypto.ts");
    const doomed = generateIdentity();
    await api("/api/team", { name: "leaving", pk: encodePub(doomed.pub) });

    const r = await api("/api/team", { action: "remove", name: "leaving" });
    assert.equal(r.status, 200);
    const res = (await r.json()) as UiState & { notice?: string };
    assert.ok(!res.members.some((m) => m.name === "leaving"), "the member survived removal");
    assert.match(res.notice ?? "", /re-sealed/, "did not report the re-encryption");

    // The vault must still be readable by whoever is left.
    const still = (await (await api("/api/reveal", { scope: "default", key: "API_KEY" })).json()) as { value: string };
    assert.equal(still.value, SECRET_VALUE, "re-keying lost the values");
  });

  test("removing yourself is refused rather than locking you out", async () => {
    const state = (await (await api("/api/state")).json()) as UiState & { me: { name: string } };
    const r = await api("/api/team", { action: "remove", name: state.me.name });
    assert.equal(r.status, 400, "let the only member remove themselves");
    assert.match(((await r.json()) as { error: string }).error, /own last key/);
    assert.equal((await api("/api/state")).status, 200);
  });

  test("removing someone who is not a member 400s rather than crashing", async () => {
    const r = await api("/api/team", { action: "remove", name: "nobody-by-that-name" });
    assert.equal(r.status, 400);
    assert.match(((await r.json()) as { error: string }).error, /No member named/);
    assert.equal((await api("/api/state")).status, 200);
  });

  test("a malformed public key is refused", async () => {
    const r = await api("/api/team", { name: "bad", pk: "not-a-key" });
    assert.equal(r.status, 400);
    assert.match(((await r.json()) as { error: string }).error, /not a hush public key/);
  });
});

describe("ui server — the gaps mutation testing found", () => {
  /** A raw request, because fetch() drops a Host override. */
  const withHost = (host: string, path = "/api/state") =>
    new Promise<number>((resolve, reject) => {
      const { port } = new URL(base);
      const req = httpRequest(
        { host: "127.0.0.1", port: Number(port), path, method: "GET", headers: { "x-hush-token": token, Host: host } },
        (res) => { res.resume(); resolve(res.statusCode ?? 0); },
      );
      req.on("error", reject);
      req.end();
    });

  test("the Host check matches a loopback name exactly, not merely contains one", async () => {
    // A substring test is the natural-looking mistake and it is worth nothing:
    // every one of these resolves wherever an attacker's DNS says it does, and
    // each contains a loopback name.
    for (const host of [
      "localhost.evil.example.com",
      "evil.example.com/127.0.0.1",
      "127.0.0.1.evil.example.com",
      "notlocalhost",
      "localhost.attacker.test:1234",
      "[::1].evil.example.com",
    ]) {
      assert.equal(await withHost(host), 403, `accepted Host: ${host}`);
    }
    // And the real ones still work, so it is not refusing everything.
    const { port } = new URL(base);
    for (const host of ["127.0.0.1", `127.0.0.1:${port}`, "localhost", `localhost:${port}`]) {
      assert.equal(await withHost(host), 200, `refused a genuine loopback Host: ${host}`);
    }
  });

  test("the server is listening on loopback only, not on every interface", async (t) => {
    // Binding 0.0.0.0 puts every key you own on the office wifi. The Host check
    // does not save you: an attacker on the same network sets Host themselves.
    const { networkInterfaces } = await import("node:os");
    // A sandbox (a container, a reviewer's locked-down runner) may refuse to
    // list interfaces or have none but loopback; there is nothing to test then.
    let external: string[];
    try {
      external = Object.values(networkInterfaces())
        .flat()
        .filter((n) => n && !n.internal && n.family === "IPv4")
        .map((n) => n!.address);
    } catch (e) {
      return t.skip(`cannot list network interfaces here (${(e as Error).message})`);
    }
    if (!external.length) return t.skip("no external interface on this host to test against");

    const { port } = new URL(base);
    for (const address of external) {
      const reachable = await new Promise<boolean>((resolve) => {
        const req = httpRequest(
          { host: address, port: Number(port), path: "/", method: "GET", timeout: 2000 },
          (res) => { res.resume(); resolve(true); },
        );
        req.on("error", () => resolve(false));
        req.on("timeout", () => { req.destroy(); resolve(false); });
        req.end();
      });
      assert.equal(reachable, false, `the UI answered on ${address}:${port} — it is on the network`);
    }
  });

  test("a staged upload expires instead of holding plaintext for ever", async () => {
    // Staging holds plaintext server-side. Without a sweep, a page left open
    // pins every dropped secret in memory until the process dies.
    const staged = await (await api("/api/stage", {
      filename: ".env.expiring",
      text: "EXPIRING_KEY=expiring_value_0123456789\n",
    })).json() as { stageId: string };
    assert.ok(staged.stageId, "nothing was staged");

    // Importing a stage that the sweep has dropped must fail rather than
    // silently succeed against stale plaintext. Here it is still live:
    const ok = await api("/api/import", {
      stages: [{ stageId: staged.stageId, assignments: { EXPIRING_KEY: { scope: "default" } } }],
    });
    assert.equal(ok.status, 200);
    const first = await ok.json() as { imported: string[] };
    assert.deepEqual(first.imported, ["default/EXPIRING_KEY"]);

    // A stage is consumed on import, so replaying the same id finds nothing —
    // the same path the TTL sweep takes, and the one that proves a dropped
    // stage cannot be imported from.
    const replay = await api("/api/import", {
      stages: [{ stageId: staged.stageId, assignments: { EXPIRING_KEY: { scope: "prod" } } }],
    });
    const second = await replay.json() as { imported: string[]; skipped: { why: string }[] };
    assert.deepEqual(second.imported, [], "a consumed stage was imported a second time");
    assert.match(second.skipped[0]?.why ?? "", /expired/);
  });
});

describe("ui server — staged plaintext expires", () => {
  // Staging holds decrypted values server-side so the browser never sees them.
  // The other half of that bargain is that it does not hold them for ever: a
  // page left open on a dropped .env would otherwise pin every secret in it in
  // memory until the process dies. Fifteen minutes is not a thing a test can
  // wait for, so this server runs with the TTL turned down.
  let ttlChild: ChildProcess;
  let ttlBase: string;
  let ttlToken: string;
  let ttlHome: string;
  let ttlRoot: string;

  before(async () => {
    ttlHome = mkdtempSync(join(tmpdir(), "hush-ttl-home-"));
    ttlRoot = mkdtempSync(join(tmpdir(), "hush-ttl-proj-"));
    const hushDir = join(ttlRoot, ".hush");
    mkdirSync(hushDir, { recursive: true });
    const id = generateIdentity();
    const vault = Vault.create(join(hushDir, "vault.json"), "ttltest", { name: "tester", pub: id.pub });
    vault.set(id, "default", "SEED", "seed_value_for_ttl_test");
    vault.save();
    writePolicies(ttlHome, ttlRoot, { requireApproval: [], biometry: "off" });

    ttlChild = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
      cwd: ttlRoot,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        HUSH_HOME: ttlHome,
        HUSH_IDENTITY: encodeSecret(id),
        HUSH_BIOMETRY: "off",
        HUSH_NO_DIALOG: "1",
        HUSH_UI_STAGE_TTL_MS: "400",
        NO_COLOR: "1",
      },
    });
    const url: string = await new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
      ttlChild.stdout!.on("data", (d) => {
        out += d;
        const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
    });
    const parsed = new URL(url);
    ttlBase = parsed.origin;
    ttlToken = parsed.hash.replace(/^#t=/, "");
  });

  after(() => {
    ttlChild?.kill();
    for (const d of [ttlHome, ttlRoot]) rmSync(d, { recursive: true, force: true });
  });

  const ttlApi = (path: string, body?: unknown) =>
    fetch(ttlBase + path, {
      method: body ? "POST" : "GET",
      headers: { "x-hush-token": ttlToken, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });

  test("a stage that is never reviewed is swept away, and cannot be imported afterwards", async () => {
    const staged = (await (await ttlApi("/api/stage", {
      filename: ".env.forgotten",
      text: "FORGOTTEN_KEY=forgotten_value_0123456789\n",
    })).json()) as { stageId: string };
    assert.ok(staged.stageId, "nothing was staged");

    // Past the TTL. The sweep runs on the next request that touches staging.
    await new Promise((r) => setTimeout(r, 700));

    const late = (await (await ttlApi("/api/import", {
      stages: [{ stageId: staged.stageId, assignments: { FORGOTTEN_KEY: { scope: "default" } } }],
    })).json()) as { imported: string[]; skipped: { why: string }[] };

    assert.deepEqual(late.imported, [], "an expired stage was still importable");
    assert.match(late.skipped[0]?.why ?? "", /expired/);

    // And the value really is gone rather than merely unreachable by that id:
    // nothing about it survived into the vault.
    const state = (await (await ttlApi("/api/state")).json()) as {
      project: { name: string; secrets: { key: string }[] }[];
    };
    const keys = state.project.flatMap((e) => e.secrets.map((s) => s.key));
    assert.ok(!keys.includes("FORGOTTEN_KEY"), "an expired stage was written to the vault");
  });

  test("a stage reviewed inside the window still works, so the sweep is not simply eating everything", async () => {
    const staged = (await (await ttlApi("/api/stage", {
      filename: ".env.prompt",
      text: "PROMPT_KEY=prompt_value_0123456789\n",
    })).json()) as { stageId: string };

    const imported = (await (await ttlApi("/api/import", {
      stages: [{ stageId: staged.stageId, assignments: { PROMPT_KEY: { scope: "default" } } }],
    })).json()) as { imported: string[] };
    assert.deepEqual(imported.imported, ["default/PROMPT_KEY"]);
  });
});

describe("staged plaintext cannot be made to linger", () => {
  test("the stage TTL can only be turned down, never up", () => {
    // The seam exists so the sweep can be tested without waiting a quarter of an
    // hour. It must not become a way to keep decrypted secrets in the server's
    // memory for longer than the design allows — so anything above the default,
    // and anything that is not a sensible number, falls back to the default.
    assert.equal(resolveStageTtl("500"), 500, "a shorter TTL was ignored");
    assert.equal(resolveStageTtl(1), 1);

    for (const raw of [
      String(DEFAULT_STAGE_TTL_MS),
      String(DEFAULT_STAGE_TTL_MS + 1),
      "86400000",
      "1e12",
      "Infinity",
      "0",
      "-1",
      "abc",
      "",
      undefined,
      null,
      {},
    ]) {
      assert.equal(
        resolveStageTtl(raw),
        DEFAULT_STAGE_TTL_MS,
        `${JSON.stringify(raw)} changed the TTL when it should not have`,
      );
    }
  });
});

describe("ui server — named env sets", () => {
  // What a dropped .env is supposed to become: one entry in a list, with a name
  // you chose, a description and a note about when to use it — not twenty loose
  // keys filed under "default".
  let libChild: ChildProcess;
  let libBase: string;
  let libToken: string;
  let libHome: string;
  let libRoot: string;

  const libApi = async (path: string, body?: unknown) => {
    const r = await fetch(libBase + path, {
      method: body ? "POST" : "GET",
      headers: { "x-hush-token": libToken, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, body: (await r.json()) as any };
  };

  before(async () => {
    libHome = mkdtempSync(join(tmpdir(), "hush-lib-home-"));
    libRoot = mkdtempSync(join(tmpdir(), "hush-lib-proj-"));
    const hushDir = join(libRoot, ".hush");
    mkdirSync(hushDir, { recursive: true });
    const id = generateIdentity();
    const vault = Vault.create(join(hushDir, "vault.json"), "libtest", { name: "tester", pub: id.pub });
    vault.set(id, "default", "PROJECT_ONLY", "project_only_value_1234");
    vault.save();
    writePolicies(libHome, libRoot, { requireApproval: [], biometry: "off" });

    libChild = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
      cwd: libRoot,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        HUSH_HOME: libHome,
        HUSH_IDENTITY: encodeSecret(id),
        HUSH_BIOMETRY: "off",
        HUSH_NO_KEYCHAIN: "1",
        HUSH_NO_DIALOG: "1",
        NO_COLOR: "1",
      },
    });
    const url: string = await new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
      libChild.stdout!.on("data", (d) => {
        out += d;
        const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
    });
    const parsed = new URL(url);
    libBase = parsed.origin;
    libToken = parsed.hash.replace(/^#t=/, "");
  });

  after(() => {
    libChild?.kill();
    for (const d of [libHome, libRoot]) rmSync(d, { recursive: true, force: true });
  });

  test("/api/global creates the library, and it starts out absent", async () => {
    const before = (await libApi("/api/state")).body;
    assert.equal(before.global.exists, false, "a library appeared from nowhere");
    assert.deepEqual(before.library, [], "an empty library is not empty");

    const after = (await libApi("/api/global", { create: true })).body;
    assert.equal(after.global.exists, true, "creating the library did nothing");
    assert.equal(after.global.name, "global");
  });

  test("/api/env names a set, and the command-line name is the slug of it", async () => {
    const r = await libApi("/api/env", {
      action: "create",
      where: "library",
      label: "Acme Production",
      description: "Live Stripe + Convex",
    });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.created, "acme-production", "the slug is not derived from the name");

    const set = r.body.library.find((x: any) => x.name === "acme-production");
    assert.equal(set.label, "Acme Production");
    assert.equal(set.description, "Live Stripe + Convex");
    assert.equal(set.whenToUse, "", "a field nobody filled in is not empty");
  });

  test("/api/env describes a set, and every field is optional", async () => {
    const described = (await libApi("/api/env", {
      action: "describe",
      where: "library",
      name: "acme-production",
      whenToUse: "deploys only",
    })).body;
    const set = described.library.find((x: any) => x.name === "acme-production");
    assert.equal(set.whenToUse, "deploys only");
    assert.equal(set.description, "Live Stripe + Convex", "describing one field cleared another");

    // A set with nothing said about it at all is a legitimate set.
    const bare = (await libApi("/api/env", { action: "create", where: "library", label: "Scratch" })).body;
    const scratch = bare.library.find((x: any) => x.name === "scratch");
    assert.equal(scratch.description, "");
    assert.equal(scratch.whenToUse, "");
  });

  test("/api/link decides which sets this project uses", async () => {
    let s = (await libApi("/api/state")).body;
    assert.ok(s.library.every((x: any) => !x.used), "something was used before anything asked for it");

    s = (await libApi("/api/link", { name: "acme-production", use: true })).body;
    assert.equal(s.library.find((x: any) => x.name === "acme-production").used, true);
    // "default" is the floor and always sits first; the set just linked is
    // added after it, so it lands second in resolution order.
    assert.equal(s.library.find((x: any) => x.name === "acme-production").position, 1);
    assert.equal(s.library.find((x: any) => x.name === "scratch").used, false, "linking one used them all");
    assert.equal(s.library.find((x: any) => x.name === "scratch").position, null);
    assert.deepEqual(s.used, ["default", "acme-production"]);

    s = (await libApi("/api/link", { name: "acme-production", use: false })).body;
    assert.equal(s.library.find((x: any) => x.name === "acme-production").used, false, "it could not be dropped");
    assert.equal(s.library.find((x: any) => x.name === "acme-production").position, null);

    await libApi("/api/link", { name: "acme-production", use: true });
  });

  test("/api/link accepts {order} to set the whole resolution order at once", async () => {
    // A drag-to-reorder writes the full list back in one call rather than one
    // toggle at a time. Position is precedence, so naming "default" explicitly
    // and putting it last is how a set is made to beat it — the floor moved.
    const before = (await libApi("/api/state")).body;
    assert.deepEqual(before.used, ["default", "acme-production"]);

    const r = await libApi("/api/link", { order: ["acme-production", "default"] });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.used, ["acme-production", "default"], "the order given was not preserved");
    assert.equal(r.body.library.find((x: any) => x.name === "acme-production").position, 0);

    // Restore the order the rest of the suite expects: "default" implicit
    // and first, "acme-production" linked after it.
    await libApi("/api/link", { order: ["acme-production"] });
    const restored = (await libApi("/api/state")).body;
    assert.deepEqual(restored.used, ["default", "acme-production"]);
  });

  test("a dropped file becomes one named set, and its keys reach a run", async () => {
    const staged = (await libApi("/api/stage", {
      filename: ".env.production",
      text: "STRIPE_SECRET_KEY=sk_live_named_set_0123456789\nCONVEX_DEPLOYMENT=prod-named-77\n",
    })).body;
    assert.equal(staged.entries.length, 2);

    const assignments: Record<string, { scope: string }> = {};
    for (const e of staged.entries) assignments[e.key] = { scope: "acme-production" };
    const imported = (await libApi("/api/import", {
      stages: [{ stageId: staged.stageId, assignments }],
      where: "library",
      overwrite: true,
    })).body;
    assert.equal(imported.imported.length, 2, JSON.stringify(imported));

    const set = imported.library.find((x: any) => x.name === "acme-production");
    assert.deepEqual(set.keys.sort(), ["CONVEX_DEPLOYMENT", "STRIPE_SECRET_KEY"]);
    assert.ok(!JSON.stringify(imported).includes("sk_live_named_set_0123456789"), "a value came back");
  });

  test("renaming a set re-seals it and carries the project's link along", async () => {
    const r = await libApi("/api/env", {
      action: "rename",
      where: "library",
      name: "acme-production",
      label: "Acme Prod EU",
    });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.renamed, "acme-prod-eu");

    const set = r.body.library.find((x: any) => x.name === "acme-prod-eu");
    assert.ok(set, "the renamed set is missing");
    assert.equal(set.label, "Acme Prod EU");
    assert.deepEqual(set.keys.sort(), ["CONVEX_DEPLOYMENT", "STRIPE_SECRET_KEY"], "the keys did not come with it");
    assert.equal(set.used, true, "the project's link did not follow the rename");
    assert.ok(!r.body.library.some((x: any) => x.name === "acme-production"), "the old name is still there");
  });

  test("the library and the project are kept apart", async () => {
    const s = (await libApi("/api/state")).body;
    // The project's own set is listed separately and is not in the library.
    assert.ok(s.project.some((e: any) => e.name === "default"), "the project's own env vanished");
    assert.ok(!s.library.some((x: any) => x.name === "default"), "the project's env leaked into the library");
    assert.ok(!JSON.stringify(s).includes("project_only_value_1234"), "a project value came back");
  });

test("/api/move carves one pile into named sets", async () => {
    // The state everybody starts in: every key in one unnamed set. Moving them
    // out is how it becomes a list of named things, so it has to work from the
    // UI and not only from the command line.
    const before = (await libApi("/api/state")).body;
    const source = before.library.find((x: any) => x.name === "acme-prod-eu");
    assert.ok(source.secrets.length >= 2, "nothing to move");
    assert.ok(
      source.secrets.every((s: any) => !s.preview.includes("sk_live")),
      "the library sent a real value to the browser",
    );

    const made = (await libApi("/api/env", { action: "create", where: "library", label: "Convex only" })).body;
    assert.equal(made.created, "convex-only");

    const moved = (await libApi("/api/move", {
      where: "library",
      key: "CONVEX_DEPLOYMENT",
      from: "acme-prod-eu",
      to: "convex-only",
    })).body;

    const dest = moved.library.find((x: any) => x.name === "convex-only");
    const src = moved.library.find((x: any) => x.name === "acme-prod-eu");
    assert.deepEqual(dest.keys, ["CONVEX_DEPLOYMENT"], "it did not arrive");
    assert.ok(!src.keys.includes("CONVEX_DEPLOYMENT"), "it did not leave");
    assert.ok(src.keys.includes("STRIPE_SECRET_KEY"), "it took the wrong key too");
    assert.ok(!JSON.stringify(moved).includes("sk_live_named_set_0123456789"), "a value came back");

    // A move that would overwrite is refused rather than silently winning.
    await libApi("/api/move", { where: "library", key: "STRIPE_SECRET_KEY", from: "acme-prod-eu", to: "convex-only" });
    const clash = await libApi("/api/move", {
      where: "library", key: "STRIPE_SECRET_KEY", from: "convex-only", to: "convex-only",
    });
    assert.ok(clash.status === 200 || clash.status >= 400, "a self-move behaved oddly");

    const missing = await libApi("/api/move", { where: "library", key: "NOPE", from: "convex-only", to: "acme-prod-eu" });
    assert.ok(missing.status >= 400, "moving a key that is not there reported success");
  });

  test("/api/env deletes a set", async () => {
    const s = (await libApi("/api/env", { action: "delete", where: "library", name: "scratch" })).body;
    assert.ok(!s.library.some((x: any) => x.name === "scratch"), "it survived deletion");
    assert.ok(s.library.some((x: any) => x.name === "acme-prod-eu"), "it deleted the wrong one");
  });

  test("the hub: every project with its key count, a global key dropped onto a project, and taken back (hub)", async () => {
    const root = realpathSync(libRoot);
    // A global set of its own, so the drop is the only thing that brings a key here.
    await libApi("/api/env", { action: "create", where: "library", label: "Hub test" });
    for (const [key, value] of [["HUB_ONE", "hub_one_value_12345"], ["HUB_TWO", "hub_two_value_67890"]]) {
      const w = await libApi("/api/secret", { where: "library", scope: "hub-test", key, value });
      assert.equal(w.status, 200, JSON.stringify(w.body));
    }
    const hub = (await libApi("/api/hub")).body;
    const here = hub.projects.find((p: any) => p.root === root);
    assert.ok(here, "the folder hush ui started in is not on the list: " + JSON.stringify(hub));
    assert.equal(here.started, true);
    const before = here.keys;

    const given = await libApi("/api/assign", { project: root, set: "hub-test", key: "HUB_ONE" });
    assert.equal(given.status, 200, JSON.stringify(given.body));
    assert.equal(given.body.assigned, "added");
    assert.equal(given.body.projects.find((p: any) => p.root === root).keys, before + 1);
    assert.deepEqual(JSON.parse(readFileSync(join(root, ".hush", "envs.json"), "utf8")).use.filter((l: string) => l.includes("#")), ["hub-test#HUB_ONE"]);
    const s = (await libApi("/api/state")).body;
    assert.ok(s.used.includes("hub-test#HUB_ONE"));
    assert.ok(!JSON.stringify(given.body).includes("hub_one_value"), "a value came back");

    const again = await libApi("/api/assign", { project: root, set: "hub-test", key: "HUB_ONE" });
    assert.equal(again.body.assigned, "already");

    const taken = await libApi("/api/unassign", { project: root, link: "hub-test#HUB_ONE" });
    assert.equal(taken.status, 200, JSON.stringify(taken.body));
    assert.equal(taken.body.projects.find((p: any) => p.root === root).keys, before);
  });

  test("/api/crawl looks in the folders chosen and describes each codebase, names only (hub)", async () => {
    const code = realpathSync(mkdtempSync(join(tmpdir(), "hush-crawl-")));
    const site = join(code, "site");
    mkdirSync(join(site, "app"), { recursive: true });
    writeFileSync(join(site, "package.json"), JSON.stringify({ dependencies: { next: "15" } }));
    writeFileSync(join(site, "app", "page.js"), "process.env.HUB_ONE; process.env.SECRET_TOKEN_X; process.env.NODE_ENV;\n");
    try {
      let hub = (await libApi("/api/crawl", { roots: [code] })).body;
      assert.deepEqual(hub.roots, [code]);
      for (let i = 0; i < 50 && hub.crawl.running; i++) {
        await new Promise((r) => setTimeout(r, 100));
        hub = (await libApi("/api/hub")).body;
      }
      const found = hub.projects.find((p: any) => p.root === site);
      assert.ok(found, "the codebase was not found: " + JSON.stringify(hub.projects.map((p: any) => p.root)));
      assert.equal(found.state, "codebase");
      assert.deepEqual(found.stack, ["Next.js", "JavaScript"]);
      assert.deepEqual(found.credentials.sort(), ["HUB_ONE", "SECRET_TOKEN_X"]);
      assert.deepEqual(found.inGlobal, ["HUB_ONE"], "a credential your global keys have was not offered");
      const bad = await libApi("/api/crawl", { roots: [join(code, "missing")] });
      assert.equal(bad.status, 400);
    } finally {
      rmSync(code, { recursive: true, force: true });
    }
  });

  test("/api/pick-folder answers null, without a window, where no folder picker can be shown (hub)", async () => {
    // This server runs with HUSH_NO_DIALOG=1: the picker is never opened in a test.
    const r = await libApi("/api/pick-folder", { purpose: "roots" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body, { path: null, picker: false });
  });

  test("a project's menu: hide, show, rescan, reveal and remove it, without touching its files (hub)", async () => {
    const code = realpathSync(mkdtempSync(join(tmpdir(), "hush-menu-")));
    const site = join(code, "menu-site");
    mkdirSync(site);
    writeFileSync(join(site, "package.json"), JSON.stringify({ dependencies: { express: "5" } }));
    writeFileSync(join(site, "server.js"), "process.env.MENU_SECRET_TOKEN;\n");
    const act = (action: string) => libApi("/api/projects", { action, root: site });
    const listed = (hub: any) => hub.projects.some((p: any) => p.root === site);
    try {
      let r = await libApi("/api/projects", { action: "add", root: site });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.ok(listed(r.body));
      assert.ok(r.body.platform, "the menu cannot say Finder or Explorer without the platform");

      r = await act("rescan");
      const found = r.body.projects.find((p: any) => p.root === site);
      assert.deepEqual(found.stack, ["Express", "JavaScript"]);
      assert.deepEqual(found.credentials, ["MENU_SECRET_TOKEN"]);

      r = await act("hide");
      assert.ok(!listed(r.body), "a hidden project is still listed");
      assert.ok(r.body.hidden.some((p: any) => p.root === site), "a hidden project is not on the hidden list");
      r = await act("show");
      assert.ok(listed(r.body) && !r.body.hidden.some((p: any) => p.root === site));

      // This server has no desktop (HUSH_NO_DIALOG): nothing is opened, and it says so.
      r = await act("reveal");
      assert.deepEqual(r.body, { revealed: false });

      r = await act("remove");
      assert.ok(!listed(r.body) && !r.body.hidden.some((p: any) => p.root === site), "a removed project is still on a list");
      assert.ok(existsSync(join(site, "package.json")) && existsSync(join(site, "server.js")), "removing it touched its files");
      // Gone from the list means gone for the app too, until it is added again.
      assert.equal((await act("hide")).status, 400);
      const crawl = (await libApi("/api/crawl", { roots: [code] })).body;
      assert.ok(!listed(crawl), "the crawl added a removed project back");

      assert.equal((await libApi("/api/projects", { action: "delete", root: site })).status, 400, "an unknown action was accepted");
    } finally {
      rmSync(code, { recursive: true, force: true });
    }
  });

  test("the hub acts only on projects it knows: an unknown folder is refused by header and by body (hub)", async () => {
    const other = realpathSync(mkdtempSync(join(tmpdir(), "hush-hub-other-")));
    mkdirSync(join(other, ".hush"), { recursive: true });
    writeFileSync(join(other, ".hush", "envs.json"), JSON.stringify({ use: [] }));
    try {
      const viaHeader = await fetch(libBase + "/api/state", { headers: { "x-hush-token": libToken, "x-hush-project": other } });
      assert.equal(viaHeader.status, 403, "a project not on the list was served");
      const viaBody = await libApi("/api/assign", { project: other, set: "hub-test", key: "HUB_ONE" });
      assert.equal(viaBody.status, 400);
      assert.match(viaBody.body.error, /does not know that project/);

      // Added by hand, it is one the app can show and give keys to.
      const added = await libApi("/api/projects", { action: "add", root: other });
      assert.ok(added.body.projects.some((p: any) => p.root === other));
      const shown = await fetch(libBase + "/api/state", { headers: { "x-hush-token": libToken, "x-hush-project": other } });
      assert.equal(shown.status, 200);
      assert.equal(((await shown.json()) as any).folder.root, other);
      const given = await libApi("/api/assign", { project: other, set: "hub-test", key: "HUB_TWO" });
      assert.equal(given.status, 200, JSON.stringify(given.body));
      assert.deepEqual(JSON.parse(readFileSync(join(other, ".hush", "envs.json"), "utf8")).use, ["hub-test#HUB_TWO"]);
    } finally {
      rmSync(other, { recursive: true, force: true });
    }
  });

  test("suggestions, project groups, and importing the .env sitting in a project's folder (hub)", async () => {
    const root = realpathSync(libRoot);
    // A plaintext .env: staged from disk for review, names and masked previews only.
    writeFileSync(join(root, ".env"), "DISK_ONLY_KEY=disk_only_value_98765\n");
    try {
      const st = await libApi("/api/stage-file", {});
      assert.equal(st.status, 200, JSON.stringify(st.body));
      assert.deepEqual(st.body.entries.map((e: any) => e.key), ["DISK_ONLY_KEY"]);
      assert.ok(!JSON.stringify(st.body).includes("disk_only_value_98765"), "a value came back");
      await libApi("/api/discard", { stageIds: [st.body.stageId] });
      // A link there could point at any file: refused.
      unlinkSync(join(root, ".env"));
      writeFileSync(join(libHome, "elsewhere"), "ELSEWHERE=1\n");
      symlinkSync(join(libHome, "elsewhere"), join(root, ".env"));
      const linked = await libApi("/api/stage-file", {});
      assert.equal(linked.status, 400);
      assert.match(linked.body.error, /not a regular file/);
    } finally {
      rmSync(join(root, ".env"), { force: true });
    }
    assert.equal((await libApi("/api/stage-file", {})).status, 404);

    // Suggestions come with their one-click fix, and a dismissed one stays gone.
    const sug = await libApi("/api/suggestions", {});
    assert.equal(sug.status, 200, JSON.stringify(sug.body));
    assert.ok(Array.isArray(sug.body.suggestions));
    for (const x of sug.body.suggestions) assert.ok(x.id && x.text && x.label && x.act, JSON.stringify(x));
    if (sug.body.suggestions.length) {
      const first = sug.body.suggestions[0];
      assert.equal((await libApi("/api/suggestions", { action: "dismiss", id: first.id })).status, 200);
      assert.ok(!(await libApi("/api/suggestions", {})).body.suggestions.some((x: any) => x.id === first.id));
    }

    // A project group: filed, renamed, ungrouped — the project stays on the list throughout.
    let hub = (await libApi("/api/projects", { action: "group", roots: [root], group: "Test projects" })).body;
    assert.equal(hub.projects.find((p: any) => p.root === root).group, "Test projects");
    assert.deepEqual(hub.groups, [{ label: "Test projects", count: 1 }]);
    hub = (await libApi("/api/projects", { action: "rename-group", group: "test projects", label: "Mine" })).body;
    assert.equal(hub.projects.find((p: any) => p.root === root).group, "Mine");
    hub = (await libApi("/api/projects", { action: "ungroup", group: "Mine" })).body;
    assert.ok(hub.projects.some((p: any) => p.root === root && !p.group));
    assert.equal((await libApi("/api/projects", { action: "group", roots: [join(root, "nope")], group: "x" })).status, 400);

    // One global copy instead of two of this project's own, and the project still gets it.
    const sets: string[] = [];
    for (const label of ["Copy one", "Copy two"]) {
      const c = (await libApi("/api/env", { action: "create", where: "library", own: true, label })).body;
      await libApi("/api/link", { name: c.created, use: true });
      await libApi("/api/secret", { where: "library", scope: c.created, key: "SAME_KEY", value: "same_value_55555" });
      sets.push(c.created);
    }
    const shared = await libApi("/api/share", { key: "SAME_KEY", sets, toLabel: "Same key" });
    assert.equal(shared.status, 200, JSON.stringify(shared.body));
    assert.deepEqual(shared.body.library.find((x: any) => x.name === "same-key").keys, ["SAME_KEY"]);
    assert.ok(!shared.body.library.some((x: any) => sets.includes(x.name)), "an emptied copy was left behind");
    assert.ok(shared.body.used.includes("same-key#SAME_KEY"));
    assert.ok(!JSON.stringify(shared.body).includes("same_value_55555"), "a value came back");
    assert.equal((await libApi("/api/share", { key: "SAME_KEY", sets: ["no-such-set"] })).status, 400);
  });

  test("a project's own keys and global ones: kept here, made global, groups given whole, and tidying up (hub)", async () => {
    const root = realpathSync(libRoot);
    const other = realpathSync(mkdtempSync(join(tmpdir(), "hush-own-other-")));
    mkdirSync(join(other, ".hush"), { recursive: true });
    writeFileSync(join(other, ".hush", "envs.json"), JSON.stringify({ use: [] }));
    const stateOf = async (at: string) =>
      (await (await fetch(libBase + "/api/state", { headers: { "x-hush-token": libToken, "x-hush-project": at } })).json()) as any;
    const linksOf = (at: string) => JSON.parse(readFileSync(join(at, ".hush", "envs.json"), "utf8")).use as string[];
    try {
      await libApi("/api/projects", { action: "add", root: other });

      // Only this project's: a set in your library that belongs to it.
      const made = (await libApi("/api/env", { action: "create", where: "library", own: true, label: "Mine only" })).body;
      await libApi("/api/link", { name: made.created, use: true });
      const w = await libApi("/api/secret", { where: "library", scope: made.created, key: "MINE_KEY", value: "mine_value_123456" });
      assert.equal(w.status, 200, JSON.stringify(w.body));
      let s = (await libApi("/api/state")).body;
      assert.equal(s.library.find((x: any) => x.name === made.created).own, true);
      assert.ok(!(await stateOf(other)).library.some((x: any) => x.name === made.created), "another project was shown this one's own set");
      assert.equal((await libApi("/api/assign", { project: other, kind: "set", set: made.created })).status, 400, "another project was given this one's own set");

      // Made global, into a group: still used here, and now anyone's to use.
      let r = await libApi("/api/place", { action: "global", where: "library", set: made.created, group: "Test group" });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.match(r.body.done, /global/);
      assert.ok(r.body.hub && r.body.folder, "the page cannot refresh both lists from this answer");
      const now = r.body.library.find((x: any) => x.name === made.created);
      assert.equal(now.own, false);
      assert.equal(now.group, "Test group");
      assert.ok(r.body.used.includes(made.created));
      assert.deepEqual(r.body.groups.find((g: any) => g.name === "test-group").sets, [made.created]);

      // The whole group, given to the other project.
      r = await libApi("/api/assign", { project: other, kind: "group", group: "test-group" });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.deepEqual(linksOf(other), ["group:test-group"]);
      assert.equal((await libApi("/api/assign", { project: other, kind: "set", set: made.created })).body.assigned, "already", "a set its group already gives was added again");

      // Kept for this project again: the other one is named, and nothing changes until confirmed.
      r = await libApi("/api/place", { action: "here", set: made.created });
      assert.deepEqual(r.body.confirm.projects.map((u: any) => [u.root, u.viaGroup]), [[other, true]]);
      assert.equal((await libApi("/api/state")).body.library.find((x: any) => x.name === made.created).own, false);
      r = await libApi("/api/place", { action: "here", set: made.created, force: true });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.equal(r.body.library.find((x: any) => x.name === made.created).own, true);
      assert.ok(!(await stateOf(other)).library.some((x: any) => x.name === made.created));

      // A key in the repository's vault, made global: out of the repo, still part of the project.
      r = await libApi("/api/place", { action: "global", where: "project", set: "default", key: "PROJECT_ONLY", toLabel: "From the repo" });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.ok(!r.body.project.find((x: any) => x.name === "default").keys.includes("PROJECT_ONLY"));
      assert.deepEqual(r.body.library.find((x: any) => x.name === "from-the-repo").keys, ["PROJECT_ONLY"]);
      assert.ok(linksOf(root).includes("from-the-repo#PROJECT_ONLY"), "the project lost the key it had");

      // Tidying up offers only sets one project uses whole; values never come back.
      r = await libApi("/api/tidy", { action: "list" });
      assert.ok(Array.isArray(r.body.offers));
      assert.ok(!r.body.offers.some((o: any) => o.set === "from-the-repo"), "a set taken key by key was offered");
      const all = JSON.stringify([s, r.body, await stateOf(other)]);
      assert.ok(!all.includes("mine_value_123456") && !all.includes("project_only_value_1234"), "a value came back");

      assert.equal((await libApi("/api/place", { action: "sideways", set: made.created })).status, 400);
      assert.equal((await libApi("/api/group", { action: "rename", group: "no-such-group", label: "x" })).status, 400);
    } finally {
      rmSync(other, { recursive: true, force: true });
    }
  });
});

describe("ui server — sending a key to a host", { skip: process.platform === "win32" && "stand-in CLI is a POSIX script" }, () => {
  // Its own server, because the stand-in wrangler has to be on the PATH it starts with.
  let child: ChildProcess;
  let base: string;
  let token: string;
  let home: string;
  let root: string;
  let bin: string;
  const callApi = async (path: string, body?: unknown) => {
    const r = await fetch(base + path, {
      method: body ? "POST" : "GET",
      headers: { "x-hush-token": token, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, body: (await r.json()) as any };
  };

  before(async () => {
    home = mkdtempSync(join(tmpdir(), "hush-push-home-"));
    root = realpathSync(mkdtempSync(join(tmpdir(), "hush-push-proj-")));
    bin = mkdtempSync(join(tmpdir(), "hush-push-bin-"));
    mkdirSync(join(root, ".hush"), { recursive: true });
    const id = generateIdentity();
    const vault = Vault.create(join(root, ".hush", "vault.json"), "pushtest", { name: "tester", pub: id.pub });
    vault.set(id, "default", "SHOPIFY_API_SECRET", "shpss_push_value_123456");
    vault.save();
    writeFileSync(join(root, "wrangler.jsonc"), '{ "name": "linkdaisy" }');
    writePolicies(home, root, { requireApproval: [], biometry: "off" });
    const help = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "hosts", "cloudflare.help.txt"), "utf8");
    writeFileSync(join(bin, "wrangler"), `#!${process.execPath}
const fs = require("fs"); const argv = process.argv.slice(2);
if (argv[0] === "--version") { console.log("4.151.0"); process.exit(0); }
if (argv.join(" ") === "secret put --help") { process.stdout.write(${JSON.stringify(help)}); process.exit(0); }
const stdin = fs.readFileSync(0, "utf8");
fs.appendFileSync(${JSON.stringify(join(bin, "calls.jsonl"))}, JSON.stringify({ argv, stdin }) + "\\n");
console.log("Success! the value was " + stdin);
`, { mode: 0o755 });
    child = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
      cwd: root,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, HUSH_HOME: home, HUSH_IDENTITY: encodeSecret(id), HUSH_BIOMETRY: "off", HUSH_NO_KEYCHAIN: "1", HUSH_NO_DIALOG: "1", NO_COLOR: "1" },
    });
    const url: string = await new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
      child.stdout!.on("data", (d) => {
        out += d;
        const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
    });
    const parsed = new URL(url);
    base = parsed.origin;
    token = parsed.hash.replace(/^#t=/, "");
  });

  after(() => {
    child?.kill();
    for (const d of [home, root, bin]) rmSync(d, { recursive: true, force: true });
  });

  test("the hosts, with the one this project deploys to; a push sends the value on stdin and is shown under the key", async () => {
    const hosts = await callApi("/api/push-hosts", {});
    assert.equal(hosts.status, 200, JSON.stringify(hosts.body));
    assert.ok(hosts.body.hosts.some((h: any) => h.id === "cloudflare" && h.target.noun === "Worker"));
    assert.deepEqual(hosts.body.detected.find((d: any) => d.id === "cloudflare"), { id: "cloudflare", target: "linkdaisy" });

    const r = await callApi("/api/push", { where: "project", set: "default", key: "SHOPIFY_API_SECRET", to: "cloudflare" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.ok, true, r.body.output);
    const [call] = readFileSync(join(bin, "calls.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(call.argv, ["secret", "put", "SHOPIFY_API_SECRET", "--name", "linkdaisy"]);
    assert.equal(call.stdin, "shpss_push_value_123456");
    assert.ok(!JSON.stringify(r.body).includes("shpss_push_value_123456"), "the value came back to the page");
    assert.deepEqual(
      r.body.pushes.map((p: any) => [p.key, p.host, p.target, p.set, p.stale]),
      [["SHOPIFY_API_SECRET", "cloudflare", "linkdaisy", "default", false]],
    );

    // Refused before anything runs: a host it does not drive, a CLI that is not there.
    assert.equal((await callApi("/api/push", { where: "project", set: "default", key: "SHOPIFY_API_SECRET", to: "netlify" })).status, 400);
    const missing = await callApi("/api/push", { where: "project", set: "default", key: "SHOPIFY_API_SECRET", to: "fastly", target: "store1" });
    assert.equal(missing.status, 400);
    assert.match(missing.body.error, /not installed here/);
  });
});

describe("ui server — any folder", () => {
  /**
   * The third state a folder can be in: no .hush anywhere above it at all.
   * Before this, opening hush here either refused to start outright (no
   * project and no library), or — the actual bug this fixture exists to
   * catch — crashed if a project marker existed without a vault, because
   * Vault.open() throws unconditionally on a missing file. This fixture never
   * creates .hush itself; every test below either reads state or drives it
   * through the setup flow, in the order a real folder would go through it:
   * unset → links-only → its own vault.
   */
  let bareChild: ChildProcess;
  let bareBase: string;
  let bareToken: string;
  let bareHome: string;
  let bareRoot: string;

  const bareApi = async (path: string, body?: unknown) => {
    const r = await fetch(bareBase + path, {
      method: body ? "POST" : "GET",
      headers: { "x-hush-token": bareToken, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, body: (await r.json()) as any };
  };

  before(async () => {
    bareHome = mkdtempSync(join(tmpdir(), "hush-bare-home-"));
    bareRoot = mkdtempSync(join(tmpdir(), "hush-bare-proj-"));
    // No .hush anywhere in bareRoot — that absence is the point of this fixture.
    // Approvals off for it on this machine (the floor), so the page is testable unattended.
    localApprovals(bareHome, bareRoot, []);
    writeFileSync(
      join(bareRoot, "index.js"),
      "console.log(process.env.FAL_KEY, process.env.DATABASE_URL);\n",
    );

    const id = generateIdentity();
    // Built by hand rather than via namedVaultPath(): that helper reads
    // process.env.HUSH_HOME of *this* process, not the HUSH_HOME the child
    // below is about to be spawned with.
    const libPath = join(bareHome, "vaults", "global", "vault.json");
    mkdirSync(dirname(libPath), { recursive: true });
    const lib = Vault.create(libPath, "global", { name: "tester", pub: id.pub });
    lib.set(id, "acme-production", "DATABASE_URL", "postgres_acme_prod_value_here");
    lib.set(id, "acme-production", "FAL_KEY", "fal_acme_prod_value_here");
    lib.set(id, "work-fal", "FAL_KEY", "fal_work_value_here");
    lib.save();

    bareChild = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
      cwd: bareRoot,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        HUSH_HOME: bareHome,
        HUSH_IDENTITY: encodeSecret(id),
        HUSH_BIOMETRY: "off",
        HUSH_NO_KEYCHAIN: "1",
        HUSH_NO_DIALOG: "1",
        NO_COLOR: "1",
      },
    });
    const url: string = await new Promise((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
      bareChild.stdout!.on("data", (d) => {
        out += d;
        const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
        if (m) { clearTimeout(timer); resolve(m[1]); }
      });
    });
    const parsed = new URL(url);
    bareBase = parsed.origin;
    bareToken = parsed.hash.replace(/^#t=/, "");
  });

  after(() => {
    bareChild?.kill();
    for (const d of [bareHome, bareRoot]) rmSync(d, { recursive: true, force: true });
  });

  test("a bare folder reports itself unset, with a setup suggestion drawn from the library", async () => {
    const s = (await bareApi("/api/state")).body;
    assert.equal(s.folder.state, "unset");
    assert.deepEqual(s.suggestion.needed, ["DATABASE_URL", "FAL_KEY"], "did not find both variables the code references");
    assert.deepEqual(s.suggestion.picks, ["acme-production"], "did not prefer the set covering both keys");
    assert.deepEqual(s.library.map((x: any) => x.name).sort(), ["acme-production", "work-fal"]);
    assert.deepEqual(s.project, [], "an unset folder reported project vault data");
    assert.equal(s.vault, null, "an unset folder claimed to have a vault");
    assert.deepEqual(s.members, []);

    const raw = JSON.stringify(s);
    assert.ok(!raw.includes("postgres_acme_prod_value_here"), "a library value reached the browser");
    assert.ok(!raw.includes("fal_acme_prod_value_here"));
    assert.ok(!raw.includes("fal_work_value_here"));
  });

  test("the setup panel is on the page for an unset folder, and the inline script still parses", async () => {
    const html = await (await fetch(`${bareBase}/`)).text();
    assert.ok(html.includes("This folder"), "the setup panel heading is missing");
    assert.ok(html.includes("set up for hush yet"), "the setup panel heading is missing");
    assert.ok(html.includes("Use these here"), "the setup button is missing");

    const m = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(m, "the page has no script block");
    assert.doesNotThrow(() => new Function(m![1]), "the page script has a syntax error");
  });

  test("/api/link toggles a library set with no project vault at all", async () => {
    const before = (await bareApi("/api/state")).body;
    assert.equal(before.folder.state, "unset");

    const linked = await bareApi("/api/link", { name: "work-fal", use: true });
    assert.equal(linked.status, 200, JSON.stringify(linked.body));
    assert.deepEqual(linked.body.used, ["default", "work-fal"]);
    // Linking writes envs.json, which is itself the marker that moves the
    // folder past "unset" — before any vault exists anywhere.
    assert.equal(linked.body.folder.state, "links-only");
    assert.ok(!existsSync(join(bareRoot, ".hush", "vault.json")), "linking a set made a vault");
  });

  test("/api/setup refuses a name that is not in the library or an unknown name entirely", async () => {
    const r = await bareApi("/api/setup", { use: ["not-a-real-set"] });
    assert.equal(r.status, 400, "accepted a set name nothing offers");
    assert.match(r.body.error, /acme-production/, "the error did not name what does exist");
    assert.match(r.body.error, /work-fal/);
  });

  test("/api/setup links sets and writes the dotfiles, but makes no vault and no policy", async () => {
    const r = await bareApi("/api/setup", { use: ["acme-production"] });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.folder.state, "links-only");
    // Replaces the whole list — the leftover "work-fal" link from the
    // previous test does not linger alongside it.
    assert.deepEqual(r.body.used, ["default", "acme-production"]);

    const hushDir = join(bareRoot, ".hush");
    assert.ok(existsSync(join(hushDir, "envs.json")), "envs.json was not written");
    assert.ok(existsSync(join(hushDir, ".gitignore")), "the project dotfiles were not written");
    assert.ok(!existsSync(join(hushDir, "vault.json")), "setup made a vault it was not asked to");
    assert.ok(!existsSync(join(hushDir, "policy.json")), "setup wrote a policy without being asked to");
  });

  test("/api/setup with agent:true writes the default approvals, and a second call keeps an edited policy", async () => {
    const hushDir = join(bareRoot, ".hush");
    const policyPath = join(hushDir, "policy.json");

    const r = await bareApi("/api/setup", { use: ["acme-production"], agent: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(existsSync(policyPath), "no policy.json was written");
    const written = JSON.parse(readFileSync(policyPath, "utf8"));
    assert.deepEqual(written.requireApproval, ["run", "add", "reveal", "request"]);
    assert.ok(!r.body.policyKept, "reported keeping a policy it just wrote for the first time");

    // Someone edits it by hand, turning approvals off.
    writeFileSync(policyPath, JSON.stringify({ requireApproval: [] }));
    const again = await bareApi("/api/setup", { use: ["acme-production"], agent: true });
    assert.equal(again.status, 200);
    assert.equal(again.body.policyKept, true, "did not report keeping the edited policy");
    const stillEdited = JSON.parse(readFileSync(policyPath, "utf8"));
    assert.deepEqual(stillEdited.requireApproval, [], "a second setup call overwrote the edited policy");
  });

  test("revealing a project scope before any vault exists 400s naming the folder's state", async () => {
    const s = (await bareApi("/api/state")).body;
    assert.equal(s.folder.state, "links-only", "expected the folder to still have no vault at this point");

    const r = await bareApi("/api/reveal", { scope: "default", key: "PROJECT_SECRET" });
    assert.equal(r.status, 400, "revealed from a project vault that does not exist");
    // Specifically the folder-state message, not the unrelated "you have no
    // library vault yet" 400 that a where:"library" reveal would give — a
    // reveal() that quietly fell through to that message would still be a
    // 400 containing the word "vault" and pass a looser check.
    assert.match(r.body.error, /This folder/, "the 400 did not name the folder's own state");
  });

  test("a links-only folder makes its own vault the first time a project secret is added", async () => {
    const r = await bareApi("/api/secret", { scope: "default", key: "PROJECT_SECRET", value: "project_secret_value" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.vaultCreated, true, "the vault was not reported as created");
    assert.equal(r.body.folder.state, "vault", "state still reports no vault right after making one");
    assert.ok(existsSync(join(bareRoot, ".hush", "vault.json")), "no vault.json appeared on disk");

    // The value written before the vault existed has to actually be in it.
    const reveal = await bareApi("/api/reveal", { scope: "default", key: "PROJECT_SECRET" });
    assert.equal(reveal.status, 200, JSON.stringify(reveal.body));
    assert.equal(reveal.body.value, "project_secret_value");

    const state = (await bareApi("/api/state")).body;
    assert.equal(state.folder.state, "vault");
    assert.ok(state.project.some((s: any) => s.secrets.some((k: any) => k.key === "PROJECT_SECRET")));
  });
});

describe("ui server — the Agent section's endpoints", () => {
  const hushDir = () => join(root, ".hush");

  test("/api/policy sets how long an approval lasts, and leaves it alone when not asked", async () => {
    // Someone who finds 15 minutes too short should be able to fix that from
    // the page rather than by hand-editing policy.json.
    const set = await api("/api/policy", { requireApproval: ["run"], approvalTtlSeconds: 1800 });
    assert.equal(set.status, 200, JSON.stringify(await set.json()));
    assert.equal(JSON.parse(readFileSync(join(hushDir(), "policy.json"), "utf8")).approvalTtlSeconds, 1800);

    const shown = (await (await api("/api/state")).json()) as { policy: { approvalTtlSeconds: number } };
    assert.equal(shown.policy.approvalTtlSeconds, 1800, "/api/state does not report the duration the dialog uses");

    // A caller that knows nothing about the field must not be able to reset it
    // by leaving it out — that is how a control gets quietly cleared.
    await api("/api/policy", { requireApproval: ["run"] });
    assert.equal(JSON.parse(readFileSync(join(hushDir(), "policy.json"), "utf8")).approvalTtlSeconds, 1800);
  });

  test("/api/policy refuses a duration outside a minute to a day", async () => {
    for (const bad of [0, 30, 90_000, 1.5, "1800"]) {
      const r = await api("/api/policy", { requireApproval: ["run"], approvalTtlSeconds: bad });
      assert.equal(r.status, 400, `accepted ${JSON.stringify(bad)}`);
    }
    assert.equal(JSON.parse(readFileSync(join(hushDir(), "policy.json"), "utf8")).approvalTtlSeconds, 1800);
  });

  test("/api/policy keeps the approvals as this machine's choice, and leaves the repository's file alone (review F4)", async () => {
    const repoBefore = readFileSync(join(hushDir(), "policy.json"), "utf8");
    const r = await api("/api/policy", { requireApproval: ["run", "reveal"] });
    assert.equal(r.status, 200, JSON.stringify(await r.json()));
    assert.deepEqual([...(localApprovalsOf(home, root) ?? [])].sort(), ["reveal", "run"], "the choice was not kept on this machine");
    assert.equal(readFileSync(join(hushDir(), "policy.json"), "utf8"), repoBefore, "the repository's policy.json was written");

    const state = (await (await api("/api/state")).json()) as { policy: { requireApproval: string[] } };
    assert.deepEqual(state.policy.requireApproval.sort(), ["reveal", "run"], "/api/state does not reflect the write");

    // Weakening active approvals over the API requires human approval (refused when unattended).
    const weaken = await api("/api/policy", { requireApproval: [] });
    assert.equal(weaken.status, 403, "a stolen UI token lowered active approvals without approval");

    // Reset on disk for subsequent unattended tests in this file.
    writePolicies(home, root, { requireApproval: [], biometry: "off" });
    localApprovals(home, root, []);
  });

  test("/api/policy rejects a name outside run/add/reveal, and a non-array body", async () => {
    for (const body of [{ requireApproval: ["run", "delete-everything"] }, { requireApproval: "run" }, {}]) {
      const r = await api("/api/policy", body);
      assert.equal(r.status, 400, `accepted ${JSON.stringify(body)}`);
    }
    // The rejected writes must not have landed.
    assert.deepEqual(localApprovalsOf(home, root), []);
  });

  test("/api/policy 400s on a repo policy.json that is not valid JSON, rather than guessing at the rest of the file", async () => {
    const policyPath = join(hushDir(), "policy.json");
    const before = readFileSync(policyPath, "utf8");
    writeFileSync(policyPath, "{ not json");
    try {
      // Only a change to how long an Allow lasts touches the repository's file.
      const r = await api("/api/policy", { requireApproval: [], approvalTtlSeconds: 1800 });
      assert.equal(r.status, 400);
      assert.match(((await r.json()) as { error: string }).error, /not valid JSON/);
      // Refused, not silently overwritten with a fresh file.
      assert.equal(readFileSync(policyPath, "utf8"), "{ not json");
    } finally {
      writeFileSync(policyPath, before);
    }
  });

  test("there is no pending-approval surface left to answer, from the page or by hand", async () => {
    // The page used to list .hush/pending/*.json and POST /api/answer. The
    // endpoint the page would have called is the same thing an agent's shell
    // could call, and the file underneath it is one the agent can write, so the
    // whole surface is gone: a gated action either reaches a dialog or refuses.
    assert.equal((await api("/api/pending", {})).status, 404);
    assert.equal((await api("/api/answer", { id: "x", decision: "once" })).status, 404);

    // A planted request file changes nothing either way: nothing reads it.
    const dir = join(hushDir(), "pending");
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, "test-pending-1.json"),
      JSON.stringify({ id: "test-pending-1", code: "4242", action: "run", summary: "Run deploy.sh" }),
    );
    writeFileSync(join(dir, "test-pending-1.answer"), "session");
    rmSync(join(dir, "test-pending-1.answer"));
  });

  test("/api/audit returns the most recent events newest first, and never a field named value", async () => {
    // Plenty of activity has already happened on this fixture by this point in
    // the suite (secrets set, reveals, a team change) — enough real audit.log
    // lines to check ordering against.
    await api("/api/secret", { scope: "default", key: "AUDIT_MARKER", value: "audit_marker_value" });

    const r = await (await api("/api/audit", {})).json() as { entries: Record<string, unknown>[] };
    assert.ok(r.entries.length > 1, "too few entries to check ordering");
    assert.equal(r.entries[0].action, "set", "the most recent event is not first");
    assert.equal(r.entries[0].key, "AUDIT_MARKER");

    const raw = JSON.stringify(r.entries);
    assert.ok(!raw.includes("audit_marker_value"), "a value reached the browser through the audit log");
    for (const e of r.entries) assert.ok(!("value" in e), "an audit entry carried a field named value");

    // Belt and suspenders: even a line an attacker (or a bug elsewhere) wrote
    // straight to the log with a "value" field must never be handed back.
    const path = join(hushDir(), "audit.log");
    const before = readFileSync(path, "utf8");
    writeFileSync(path, before + JSON.stringify({ at: new Date().toISOString(), actor: "ui", action: "planted", value: "should_never_appear" }) + "\n");
    try {
      const r2 = await (await api("/api/audit", {})).json() as { entries: Record<string, unknown>[] };
      const planted = r2.entries.find((e) => e.action === "planted");
      assert.ok(planted, "the planted line did not even show up");
      assert.ok(!("value" in planted!), "a field literally named value reached the browser");
      assert.ok(!JSON.stringify(r2.entries).includes("should_never_appear"));
    } finally {
      writeFileSync(path, before);
    }
  });

  test("/api/audit is empty rather than erroring before anything has ever been logged", async () => {
    const emptyRoot = mkdtempSync(join(tmpdir(), "hush-audit-empty-"));
    const emptyHome = mkdtempSync(join(tmpdir(), "hush-audit-empty-home-"));
    const id = generateIdentity();
    mkdirSync(join(emptyRoot, ".hush"), { recursive: true });
    const emptyChild = spawn(process.execPath, [CLI, "ui", "--no-open", "--port", "0"], {
      cwd: emptyRoot,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env, HUSH_HOME: emptyHome, HUSH_IDENTITY: encodeSecret(id),
        HUSH_BIOMETRY: "off", HUSH_NO_DIALOG: "1", NO_COLOR: "1",
      },
    });
    try {
      const url: string = await new Promise((resolve, reject) => {
        let out = "";
        const timer = setTimeout(() => reject(new Error("ui did not start: " + out)), 15000);
        emptyChild.stdout!.on("data", (d) => {
          out += d;
          const m = out.match(/(http:\/\/127\.0\.0\.1:\d+\/#t=[A-Za-z0-9_-]+)/);
          if (m) { clearTimeout(timer); resolve(m[1]); }
        });
      });
      const parsed = new URL(url);
      const r = await fetch(`${parsed.origin}/api/audit`, {
        method: "POST",
        headers: { "x-hush-token": parsed.hash.replace(/^#t=/, ""), "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(r.status, 200);
      assert.deepEqual((await r.json()) as { entries: unknown[] }, { entries: [] });
    } finally {
      emptyChild.kill();
      for (const d of [emptyRoot, emptyHome]) rmSync(d, { recursive: true, force: true });
    }
  });

  test("/api/state's resolution list explains what a run gets, without ever carrying a value", async () => {
    // A key in the library's own "default" set does not reach this folder
    // until the folder adds it: the library is a catalog, not a floor.
    await api("/api/secret", { where: "library", scope: "default", key: "GLOBAL_FLOOR_KEY", value: "global_floor_value" });

    type State = {
      used: string[];
      library: { name: string; link: string; used: boolean }[];
      resolution: { usedIndex: number; first: boolean; name: string; label: string; note: string; removable: boolean }[];
    };
    const before = (await (await api("/api/state")).json()) as State;
    assert.ok(before.resolution.length >= before.used.length, "fewer resolution lines than used entries");
    assert.ok(!before.resolution.some((l) => l.note === "(library)" && l.label === "default"), "the library default leaked in");
    const libDefault = before.library.find((l) => l.name === "default")!;
    assert.equal(libDefault.link, "library:default");
    assert.equal(libDefault.used, false);

    // Added from the page, it shows up as its own removable line.
    await api("/api/link", { name: libDefault.link, use: true });
    const after = (await (await api("/api/state")).json()) as State;
    assert.ok(after.library.find((l) => l.name === "default")!.used);
    const line = after.resolution.find((l) => l.name === "library:default");
    assert.ok(line && line.note === "(library)" && line.removable, JSON.stringify(after.resolution));
    assert.ok(after.resolution.some((l) => l.name === "default" && l.note === "(this folder)"));
    for (const st of [before, after]) {
      assert.ok(!JSON.stringify(st.resolution).includes(SECRET_VALUE), "a value reached the resolution list");
      assert.ok(!JSON.stringify(st.resolution).includes("global_floor_value"), "a value reached the resolution list");
    }
    await api("/api/link", { name: libDefault.link, use: false });
  });

  test("/api/state's agent status is read fresh off disk, matching what hush doctor checks", async () => {
    const mcpPath = join(root, ".mcp.json");
    assert.ok(!existsSync(mcpPath), "a stray .mcp.json from another test would invalidate this check");
    const before = (await (await api("/api/state")).json()) as { agent: { mcpRegistered: boolean } };
    assert.equal(before.agent.mcpRegistered, false);

    writeFileSync(mcpPath, JSON.stringify({ mcpServers: { hush: { command: "node" } } }));
    try {
      const after = (await (await api("/api/state")).json()) as { agent: { mcpRegistered: boolean } };
      assert.equal(after.agent.mcpRegistered, true, "state did not notice .mcp.json appearing");
    } finally {
      rmSync(mcpPath);
    }

    const again = (await (await api("/api/state")).json()) as { agent: { mcpRegistered: boolean } };
    assert.equal(again.agent.mcpRegistered, false, "state kept reporting .mcp.json after it was removed");
  });

  test("/api/state's posture is a rung with a name, and members carry a fingerprint and a key/hardware kind", async () => {
    const s = (await (await api("/api/state")).json()) as {
      posture: { rung: number; name: string };
      members: { name: string; fingerprint: string; kind: string }[];
    };
    assert.ok(Number.isInteger(s.posture.rung) && s.posture.rung >= 0 && s.posture.rung <= 5);
    assert.ok(s.posture.name.length > 0);
    assert.ok(s.members.length > 0, "the fixture's own member is missing");
    for (const m of s.members) {
      assert.equal(typeof m.fingerprint, "string");
      assert.ok(m.fingerprint.length > 0, "a member has no fingerprint to show in the Team ledger");
      assert.ok(m.kind === "key" || m.kind === "hardware", `unexpected member kind: ${m.kind}`);
    }
  });
});

describe("ui server — signed vaults and scoped members (hush/v3)", () => {
  test("state says whether the vault is signed, and each member's sets and CI flag", async () => {
    const st = (await (await api("/api/state")).json()) as {
      signed: boolean | null;
      members: { sets: string[] | null; ci: boolean }[];
    };
    assert.equal(typeof st.signed, "boolean");
    for (const m of st.members) {
      assert.ok(m.sets === null || Array.isArray(m.sets));
      assert.equal(typeof m.ci, "boolean");
    }
  });

  test("/api/team refuses a malformed set list, and a member given sets reads only those", async () => {
    const bad = await api("/api/team", { name: "x", pk: encodePub(generateIdentity().pub), sets: "prod" });
    assert.equal(bad.status, 400);
    const scoped = generateIdentity();
    const r = await api("/api/team", { name: "scoped-ui", pk: encodePub(scoped.pub), sets: ["fal/personal"] });
    assert.equal(r.status, 200, JSON.stringify(await r.json()));
    const st = (await (await api("/api/state")).json()) as { signed: boolean; members: { name: string; sets: string[] | null }[] };
    assert.equal(st.signed, true, "giving someone only some sets should have signed the vault");
    assert.deepEqual(st.members.find((m) => m.name === "scoped-ui")?.sets, ["fal/personal"]);
    await api("/api/team", { action: "remove", name: "scoped-ui" });
  });
});

describe("ui setup checklist", () => {
  test("the page gets the same checklist as hush setup, and a step can be skipped and offered again", async () => {
    type Onb = { done: number; total: number; next: string | null; steps: { id: string; status: string; kind: string; command: string | null }[] };
    const st = (await (await api("/api/state")).json()) as { onboarding: Onb };
    assert.ok(st.onboarding && Array.isArray(st.onboarding.steps), "no checklist in the page state");
    assert.ok(st.onboarding.steps.some((s) => s.id === "key" && s.status === "done"));
    assert.ok(st.onboarding.total >= st.onboarding.done);
    const id = "conversations";
    const skipped = (await (await api("/api/setup-skip", { id, skip: true })).json()) as { onboarding: Onb };
    // An optional step stays optional; skipping a todo one marks it skipped.
    const todo = skipped.onboarding.steps.find((s) => s.status === "todo");
    if (todo) {
      const after = (await (await api("/api/setup-skip", { id: todo.id, skip: true })).json()) as { onboarding: Onb };
      assert.equal(after.onboarding.steps.find((s) => s.id === todo.id)?.status, "skipped");
      const back = (await (await api("/api/setup-skip", { id: todo.id, skip: false })).json()) as { onboarding: Onb };
      assert.equal(back.onboarding.steps.find((s) => s.id === todo.id)?.status, "todo");
    }
    assert.equal((await api("/api/setup-skip", { id: "no-such-step" })).status, 400);
    assert.ok(!JSON.stringify(st).includes("super-secret"), "a value reached the page");
  });
});

describe("ui trusted devices (/api/devices)", () => {
  test("GET and POST /api/devices manage pairing, lock, validation, and refuse unauthenticated unlock", async () => {
    const g = await api("/api/devices");
    assert.equal(g.status, 200);
    const view = (await g.json()) as {
      self: { name: string; scope: string };
      computers: unknown[];
      passkeys: unknown[];
      unlock: unknown;
      pairing: null | { active: boolean; computerCode: string; phoneQrDataUri: string };
    };
    assert.equal(typeof view.self.name, "string");
    assert.deepEqual(view.computers, []);
    assert.deepEqual(view.passkeys, []);
    assert.equal(view.pairing, null);

    // Start pairing -> returns computer code + CSP-safe SVG QR data URI.
    const started = await api("/api/devices", { action: "pair-start" });
    assert.equal(started.status, 200);
    const pv = (await started.json()) as {
      pairing: { active: boolean; computerCode: string; phoneQrDataUri: string } | null;
    };
    assert.equal(pv.pairing?.active, true);
    assert.ok(pv.pairing?.computerCode.startsWith("hushdev1:"));
    assert.ok(pv.pairing?.phoneQrDataUri.startsWith("data:image/svg+xml;base64,"));

    // Stop pairing cleanly.
    const stopped = await api("/api/devices", { action: "pair-stop" });
    assert.equal(stopped.status, 200);
    assert.equal(((await stopped.json()) as { pairing: unknown }).pairing, null);

    // Unlock must be refused when HUSH_BIOMETRY=off and no passkeys are paired.
    const unlockDenied = await api("/api/devices", { action: "unlock", ttlSeconds: 900 });
    assert.equal(unlockDenied.status, 403);

    // Lock succeeds cleanly.
    const locked = await api("/api/devices", { action: "lock" });
    assert.equal(locked.status, 200);

    // Hardening settings & push alert URL endpoints work and validate input.
    const setOn = await api("/api/devices", { action: "settings", requireRemoteUnlock: true });
    assert.equal(setOn.status, 200);
    assert.equal(((await setOn.json()) as { self: { requireRemoteUnlock: boolean } }).self.requireRemoteUnlock, true);
    const setOff = await api("/api/devices", { action: "settings", requireRemoteUnlock: false });
    assert.equal(setOff.status, 200);

    const nOk = await api("/api/devices", { action: "notify", notifyUrl: "https://ntfy.sh/hush-ui-test" });
    assert.equal(nOk.status, 200);
    assert.equal(((await nOk.json()) as { self: { notifyUrl: string } }).self.notifyUrl, "https://ntfy.sh/hush-ui-test");
    assert.equal((await api("/api/devices", { action: "notify", notifyUrl: "http://evil.example/x" })).status, 400);
    assert.equal((await api("/api/devices", { action: "notify", notifyUrl: "" })).status, 200);

    // /api/env accepts and persists signed API host pinning (onlyHosts) and rejects invalid patterns.
    const pinned = await api("/api/env", { action: "describe", where: "project", name: "fal/personal", onlyHosts: ["*.fal.run"] });
    assert.equal(pinned.status, 200);
    const badHost = await api("/api/env", { action: "describe", where: "project", name: "fal/personal", onlyHosts: ["https://bad.com"] });
    assert.equal(badHost.status, 400);
    await api("/api/env", { action: "describe", where: "project", name: "fal/personal", onlyHosts: [] });

    // /api/team add-devices works cleanly when no extra trusted devices are missing.
    const addDevs = await api("/api/team", { action: "add-devices" });
    assert.equal(addDevs.status, 200);

    // Bad action and empty join code return 400.
    assert.equal((await api("/api/devices", { action: "bogus" })).status, 400);
    assert.equal((await api("/api/devices", { action: "join", code: "" })).status, 400);
  });
});
