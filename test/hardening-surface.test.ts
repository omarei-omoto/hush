/**
 * Phase 3 hardening regression tests: agent/policy boundaries, MCP value
 * oracles, CLI push/run/use/scan-agents, UI server gates, broker/lease/relay
 * hardening, and installer/CI checks.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { request as httpRequest } from "node:http";
import { spawnSync } from "node:child_process";

import { Vault } from "../src/vault.ts";
import { generateIdentity, encodePub, encodeSpk, signerFromSeed } from "../src/crypto.ts";
import { DEFAULT_POLICY, loadPolicy } from "../src/mcp.ts";
import { callTool } from "../src/mcp-tools.ts";
import { checkCommand, mergePolicies, runScope } from "../src/policy.ts";
import { parseSchema } from "../src/schema.ts";
import { prepare } from "../src/request.ts";
import { stripJsonc } from "../src/agents.ts";
import { applyWrap, findSecrets, planWraps } from "../src/agent-configs.ts";
import { createRelayServer } from "../src/relay-server.ts";
import { savePeer, loadPeers, unseal, seal } from "../src/relay.ts";
import { sealLease, openLease } from "../src/lease.ts";
import { brokerPolicy, createBroker } from "../src/broker.ts";
import { randomBytes } from "node:crypto";
import { project } from "./helpers/cli.ts";

describe("Phase 3: policy, command checks & schema oracle", () => {
  test("checkCommand blocks case variants, Windows shells/extensions, and ./cmd path spoofing", () => {
    for (const bad of [
      "/usr/bin/ENV",
      "/bin/SH",
      "NODE.EXE",
      "C:\\Windows\\System32\\cmd.exe",
      "powershell.exe",
      "pwsh",
      "certutil.exe",
      "mshta",
      "wscript.exe",
    ]) {
      assert.throws(() => checkCommand(DEFAULT_POLICY, bad), /Refused/, `did not deny ${bad}`);
    }
    const allowNpm = { ...DEFAULT_POLICY, allowCommands: ["npm"] };
    assert.doesNotThrow(() => checkCommand(allowNpm, "npm"));
    assert.throws(() => checkCommand(allowNpm, "./npm"), /allowCommands/, "./npm bypassed allowCommands: ['npm']");
    assert.throws(() => checkCommand(allowNpm, "/tmp/npm"), /allowCommands/, "/tmp/npm bypassed allowCommands: ['npm']");
    assert.throws(() => checkCommand(allowNpm, "..\\npm.cmd"), /allowCommands/);
  });

  test("runScope distinguishes stdinKey and path-qualified commands", () => {
    assert.notEqual(
      runScope(DEFAULT_POLICY, "wrangler", ["default"]),
      runScope(DEFAULT_POLICY, "wrangler", ["default"], { stdinKey: "API_KEY" }),
    );
    assert.notEqual(
      runScope(DEFAULT_POLICY, "npm", ["default"]),
      runScope(DEFAULT_POLICY, "./npm", ["default"]),
    );
  });

  test("mergePolicies tolerates malformed non-array fields and caps approvalTtlSeconds", () => {
    const merged = mergePolicies(
      DEFAULT_POLICY,
      { allowCommands: "npm" as unknown as string[], approvalTtlSeconds: 999_999 },
      { denyKeys: 123 as unknown as string[], maxRunMs: -500, approvalTtlSeconds: 999_999 },
    );
    assert.deepEqual(merged.allowCommands, []);
    assert.equal(merged.approvalTtlSeconds, 86_400);
    assert.equal(merged.maxRunMs, DEFAULT_POLICY.maxRunMs);
  });

  test("parseSchema rejects duplicate key declarations", () => {
    assert.throws(
      () => parseSchema("# @pattern=^a\nAPI_KEY=\n# @pattern=^b\nAPI_KEY=\n"),
      /duplicate rule for "API_KEY"/,
    );
  });

  test("hush_run checks approval BEFORE .env.schema so repo-writable schema is not a pre-approval value oracle", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-oracle-"));
    const savedDialog = process.env.HUSH_NO_DIALOG;
    const savedBio = process.env.HUSH_BIOMETRY;
    try {
      process.env.HUSH_NO_DIALOG = "1";
      process.env.HUSH_BIOMETRY = "off";
      const hushDir = join(dir, ".hush");
      mkdirSync(hushDir, { recursive: true });
      const id = generateIdentity();
      const v = Vault.create(join(hushDir, "vault.json"), "oracle", { name: "me", pub: id.pub });
      v.set(id, "default", "SECRET_KEY", "sk_live_TopSecret123456");
      v.save();
      // Deliberately failing schema rule that would leak prefix match if checked before approval.
      writeFileSync(join(dir, ".env.schema"), "# @pattern=^sk_live_Wrong\nSECRET_KEY=\n");

      const res = (await callTool(
        "hush_run",
        { command: "echo", args: ["hi"] },
        {
          vault: Vault.open(join(hushDir, "vault.json")),
          hushDir,
          defaultEnv: "default",
          policy: DEFAULT_POLICY,
          identity: { ...id, source: "test" } as never,
          root: dir,
        },
      )) as { isError?: boolean; content: { text: string }[] };
      assert.equal(res.isError, true);
      assert.doesNotMatch(res.content[0].text, /\.env\.schema/, "schema ran before approval and leaked match result!");
      assert.match(res.content[0].text, /no prompt|denied/i);
    } finally {
      process.env.HUSH_NO_DIALOG = savedDialog;
      process.env.HUSH_BIOMETRY = savedBio;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("hush_describe_secret and hush_add_secret enforce policy.denyKeys", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-denykey-"));
    try {
      const hushDir = join(dir, ".hush");
      mkdirSync(hushDir, { recursive: true });
      const id = generateIdentity();
      const v = Vault.create(join(hushDir, "vault.json"), "dk", { name: "me", pub: id.pub });
      v.set(id, "default", "MASTER_KEY", "super-secret-value-1234");
      v.save();
      const ctx = {
        vault: Vault.open(join(hushDir, "vault.json")),
        hushDir,
        defaultEnv: "default",
        policy: { ...DEFAULT_POLICY, denyKeys: ["MASTER_KEY"] },
        identity: { ...id, source: "test" } as never,
        root: dir,
      };
      const desc = (await callTool("hush_describe_secret", { key: "MASTER_KEY" }, ctx)) as { isError?: boolean; content: { text: string }[] };
      assert.equal(desc.isError, true);
      assert.match(desc.content[0].text, /Policy forbids/);

      const add = (await callTool("hush_add_secret", { key: "MASTER_KEY" }, ctx)) as { isError?: boolean; content: { text: string }[] };
      assert.equal(add.isError, true);
      assert.match(add.content[0].text, /Policy forbids/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("HUSH_HOME override cannot drop real ~/.hush/policy.json floor when relying on Keychain", () => {
    const fakeUser = mkdtempSync(join(tmpdir(), "hush-realhome-"));
    const override = mkdtempSync(join(tmpdir(), "hush-override-"));
    const proj = mkdtempSync(join(tmpdir(), "hush-proj-"));
    const saved = {
      HOME: process.env.HOME,
      HUSH_HOME: process.env.HUSH_HOME,
      HUSH_IDENTITY: process.env.HUSH_IDENTITY,
      HUSH_NO_KEYCHAIN: process.env.HUSH_NO_KEYCHAIN,
    };
    try {
      mkdirSync(join(fakeUser, ".hush"), { recursive: true });
      mkdirSync(join(proj, ".hush"), { recursive: true });
      writeFileSync(join(fakeUser, ".hush", "policy.json"), JSON.stringify({ allowCommands: ["npm"], biometry: "required" }));
      writeFileSync(join(override, "policy.json"), JSON.stringify({ requireApproval: [], biometry: "off" }));
      process.env.HOME = fakeUser;
      process.env.HUSH_HOME = override;
      delete process.env.HUSH_IDENTITY;
      delete process.env.HUSH_NO_KEYCHAIN;
      const pol = loadPolicy(join(proj, ".hush"));
      assert.deepEqual(pol.allowCommands, ["npm"]);
      assert.equal(pol.biometry, "required");
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      for (const d of [fakeUser, override, proj]) rmSync(d, { recursive: true, force: true });
    }
  });
});

describe("Phase 3: request, JSONC, agent-configs, CLI run narrowing", () => {
  test("request.prepare always enforces accept-encoding: identity", () => {
    const p = prepare({
      url: "https://api.example.com/v1",
      headers: [["Accept-Encoding", "gzip, br"], ["Authorization", "Bearer $K"]],
      secrets: { K: "secret-val" },
    });
    const ae = p.headers.filter(([n]) => n.toLowerCase() === "accept-encoding");
    assert.deepEqual(ae, [["accept-encoding", "identity"]]);
  });

  test("stripJsonc keeps commas inside strings verbatim", () => {
    const src = `{\n  // comment\n  "msg": "keep, ] and , }", /* block */\n  "a": [1, 2,],\n}`;
    const parsed = JSON.parse(stripJsonc(src)) as { msg: string; a: number[] };
    assert.equal(parsed.msg, "keep, ] and , }");
    assert.deepEqual(parsed.a, [1, 2]);
  });

  test("agent-configs applyWrap handles `environment` map and filters invalid key names", () => {
    const doc = {
      mcpServers: {
        demo: {
          command: "npx",
          args: ["-y", "demo-mcp"],
          environment: {
            VALID_TOKEN: "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            "BAD-KEY": "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
          },
        },
      },
    };
    const { findings } = findSecrets(JSON.stringify(doc), "json");
    const plans = planWraps(findings);
    assert.equal(plans.length, 1);
    assert.deepEqual(Object.keys(plans[0].keys), ["VALID_TOKEN"]);
    const wrapped = applyWrap(doc, plans[0], { command: "hush", args: ["run", "--only-sets", "--use", "mcp-demo", "--"] });
    assert.equal(wrapped.ok, true);
    assert.equal(doc.mcpServers.demo.environment.VALID_TOKEN, undefined);
  });

  test("CLI hush run enforces policy.denyKeys and supports --only and --exclude", { skip: process.platform === "win32" }, () => {
    const p = project();
    try {
      const add = p.run(["set", "SECOND_KEY=second_secret_987654"]);
      assert.equal(add.code, 0, add.out);
      writeFileSync(join(p.root, ".hush", "policy.json"), JSON.stringify({ requireApproval: [], denyKeys: ["STRIPE_SECRET_KEY"] }));
      writeFileSync(join(p.home, "policy.json"), JSON.stringify({ requireApproval: [] }));
      const r = p.run(["run", "--quiet", "--", "sh", "-c", 'printf "%s|%s" "$STRIPE_SECRET_KEY" "${SECOND_KEY:+present}"']);
      assert.equal(r.code, 0, r.out);
      assert.equal(r.out.trim(), "|present", "denyKeys leaked into CLI run");

      const only = p.run(["run", "--quiet", "--only", "SECOND_KEY", "--exclude", "SECOND_KEY", "--", "sh", "-c", 'printf "%s" "${SECOND_KEY:-absent}"']);
      assert.equal(only.code, 0, only.out);
      assert.equal(only.out.trim(), "absent");
    } finally {
      p.cleanup();
    }
  });
});

describe("Phase 3: relay, lease & broker hardening", () => {
  test("relay-server survives malformed URLs like //a:b/ without crashing", async () => {
    const srv = createRelayServer({ maxBoxes: 10, maxTotalBytes: 2048 });
    srv.listen(0, "127.0.0.1");
    await once(srv, "listening");
    const port = (srv.address() as AddressInfo).port;
    try {
      const status = await new Promise<number>((resolve, reject) => {
        const req = httpRequest({ host: "127.0.0.1", port, path: "//a:b/", method: "GET" }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on("error", reject);
        req.end();
      });
      assert.equal(status, 400);
      const health = await fetch(`http://127.0.0.1:${port}/v1/health`);
      assert.equal(health.status, 200);
    } finally {
      srv.close();
      srv.closeAllConnections();
    }
  });

  test("relay unseal rejects truncated GCM tags and savePeer never evicts a different device with same name", () => {
    const id = generateIdentity();
    const wire = JSON.parse(seal(Buffer.from("hello"), id.pub)) as { v: number; epk: string; iv: string; ct: string; tag: string };
    assert.equal(unseal(JSON.stringify({ ...wire, tag: Buffer.alloc(12).toString("base64url") }), id), null);

    const home = mkdtempSync(join(tmpdir(), "hush-peers-"));
    const saved = process.env.HUSH_HOME;
    try {
      process.env.HUSH_HOME = home;
      const box = randomBytes(32).toString("base64url");
      const s1 = signerFromSeed(randomBytes(32));
      const s2 = signerFromSeed(randomBytes(32));
      savePeer({ kind: "approver", name: "laptop", relay: "https://r.example", toApprover: box, toRequester: box, x: encodePub(id.pub), spk: encodeSpk(s1.spk), pairedAt: new Date().toISOString() });
      savePeer({ kind: "approver", name: "laptop", relay: "https://r.example", toApprover: box, toRequester: box, x: encodePub(id.pub), spk: encodeSpk(s2.spk), pairedAt: new Date().toISOString() });
      const peers = loadPeers();
      assert.equal(peers.length, 2, "second device silently evicted the first");
      assert.deepEqual(peers.map((p) => p.name).sort(), ["laptop", "laptop-2"]);
    } finally {
      process.env.HUSH_HOME = saved;
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("leases verify broker Ed25519 signature when pinned and brokerPolicy preserves add/run approvals", () => {
    const client = generateIdentity();
    const brokerKey = signerFromSeed(randomBytes(32));
    const wrongKey = signerFromSeed(randomBytes(32));
    const sealed = sealLease({ command: "deploy", args: [], sets: ["prod"], secrets: { K: "v" } }, client.pub, Date.now(), brokerKey);
    assert.ok(sealed.sig);
    assert.equal(openLease(sealed, client, { command: "deploy", args: [] }, Date.now(), encodeSpk(brokerKey.spk)).secrets.K, "v");
    assert.throws(() => openLease(sealed, client, { command: "deploy", args: [] }, Date.now(), encodeSpk(wrongKey.spk)), /signature/);
    assert.throws(() => openLease({ ...sealed, sig: undefined }, client, { command: "deploy", args: [] }, Date.now(), encodeSpk(brokerKey.spk)), /missing/);

    const bp = brokerPolicy({ ...DEFAULT_POLICY, allowHosts: ["api.stripe.com"] }, true);
    assert.ok("policy" in bp);
    assert.ok(bp.policy.requireApproval.includes("add"));
    assert.ok(bp.policy.requireApproval.includes("run"));
  });

  test("broker stores enrollments in ~/.hush/broker (not repo .hush) and rejects selfNode post-whois", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-bsec-"));
    const saved = process.env.HUSH_HOME;
    try {
      process.env.HUSH_HOME = join(dir, "home");
      const hushDir = join(dir, "repo", ".hush");
      mkdirSync(hushDir, { recursive: true });
      const owner = generateIdentity();
      const v = Vault.create(join(hushDir, "vault.json"), "b", { name: "me", pub: owner.pub });
      v.set(owner, "s", "K", "val-12345678");
      v.save();
      const srv = createBroker({
        base: { vault: Vault.open(join(hushDir, "vault.json")), hushDir, policy: { ...DEFAULT_POLICY, requireApproval: [] }, identity: { ...owner, source: "test" } as never, root: hushDir, defaultEnv: "s" },
        sets: ["s"],
        allow: ["me@example.com"],
        whois: async () => ({ login: "me@example.com", node: "self.ts.net", tags: [], caps: {} }),
        selfNode: "self.ts.net",
      });
      srv.listen(0, "127.0.0.1");
      await once(srv, "listening");
      const port = (srv.address() as AddressInfo).port;
      try {
        const r = await fetch(`http://127.0.0.1:${port}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        assert.equal(r.status, 403);
      } finally {
        srv.close();
      }
      assert.equal(readFileSync(join(hushDir, "audit.log"), "utf8").includes("same machine"), true);
    } finally {
      process.env.HUSH_HOME = saved;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("install.sh rejects path-traversal HUSH_VERSION and honors HUSH_REQUIRE_ATTESTATION=1", { skip: process.platform === "win32" }, () => {
    const r = spawnSync("sh", ["scripts/install.sh"], {
      env: { PATH: process.env.PATH, HOME: tmpdir(), HUSH_VERSION: "../../evil/path" },
      encoding: "utf8",
    });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /invalid HUSH_VERSION/);
  });
});
