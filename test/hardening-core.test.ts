/**
 * Security & correctness regression tests for Phase 2 hardening:
 * GCM tag/IV length discipline, strict base64url, v3 rollback & revoked-admin
 * non-resurrection, three-way merge signature & rollback refusals, scoped CI
 * verification, Windows spawnPlan/PowerShell fixes, and symlink guards.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  generateIdentity, encodePub, decodePub, encodeSecret, newDek, sealValue, openValue,
  wrapDek, unwrapDek, fingerprint,
} from "../src/crypto.ts";
import { Vault, withVaultLock, type VaultFile } from "../src/vault.ts";
import { pendingChanges, hasProblems, verifyTrust, recordTrusted, TrustError } from "../src/integrity.ts";
import { mergeVaults } from "../src/merge.ts";
import { saveLinks, composeSets, globalVaultPath, globalVaultName } from "../src/library.ts";
import { escapeCmdArgument, spawnPlan } from "../src/platform.ts";
import { powershellApprovalScript, powershellSecretScript } from "../src/dialogs.ts";
import { assess } from "../src/posture.ts";
import { CLI } from "./helpers/cli.ts";

const scratch = () => mkdtempSync(join(tmpdir(), "hush-hard-"));

describe("Phase 2 crypto discipline", () => {
  test("AES-256-GCM refuses truncated 4-byte auth tags and bad IV lengths", () => {
    const dek = newDek();
    const sealed = sealValue(dek, "default", "API_KEY", "super-secret-token", 1);
    const shortTag = Buffer.from(sealed.tag, "base64").subarray(0, 4).toString("base64");
    assert.throws(() => openValue(dek, "default", "API_KEY", { ...sealed, tag: shortTag }, 1), /tag length/i);

    const shortIv = Buffer.from(sealed.iv, "base64").subarray(0, 8).toString("base64");
    assert.throws(() => openValue(dek, "default", "API_KEY", { ...sealed, iv: shortIv }, 1), /IV length/i);

    const me = generateIdentity();
    const wrap = wrapDek(dek, me.pub);
    const shortWrapTag = Buffer.from(wrap.tag, "base64").subarray(0, 4).toString("base64");
    assert.throws(() => unwrapDek({ ...wrap, tag: shortWrapTag }, me), /tag length/i);
  });

  test("decodePub rejects ANSI escape sequences smuggled inside base64url", () => {
    const crafted = "hush_pk_\x1b[2J\x1b[H" + "A".repeat(43);
    assert.throws(() => decodePub(crafted), /malformed/i);
  });
});

describe("Phase 2 rollback and merge trust enforcement", () => {
  test("replaying an older Alice-signed v3 vault is refused and never resurrects a revoked admin", () => {
    const home = scratch();
    const dir = scratch();
    const savedHome = process.env.HUSH_HOME;
    process.env.HUSH_HOME = home;
    try {
      const alice = generateIdentity();
      const bob = generateIdentity();
      const path = join(dir, "vault.json");
      const v = Vault.create(path, "team", { name: "alice", pub: alice.pub, priv: alice.priv });
      v.addRecipient(alice, "bob", encodePub(bob.pub), "admin");
      v.set(alice, "default", "SECRET", "v1-value");
      v.save();
      const gen1Snapshot = readFileSync(path, "utf8");

      // Gen 2: Alice revokes Bob.
      v.removeRecipient(alice, "bob");
      v.save();

      // Pin gen 2 on this machine.
      const v2 = Vault.open(path);
      verifyTrust(v2.reviewView(alice));

      // Replay genuine Alice-signed gen 1 vault.
      writeFileSync(path, gen1Snapshot);
      const v1 = Vault.open(path);
      const pending = pendingChanges(v1.reviewView(alice));
      assert.ok(pending.rolledBack, "rollback was not detected in pendingChanges");
      assert.equal(hasProblems(pending), true, "rollback did not trigger hasProblems");
      assert.throws(() => verifyTrust(v1.reviewView(alice)), TrustError);

      // Even if recordTrusted were called on a rolled-back view, seen.admins must not resurrect Bob.
      recordTrusted(v1.reviewView(alice));
      const seen = JSON.parse(readFileSync(join(home, "seen", `${v2.data.id}.json`), "utf8"));
      assert.ok(!Object.hasOwn(seen.admins, fingerprint(bob.pub)), "revoked admin was resurrected in seen.admins");
    } finally {
      if (savedHome === undefined) delete process.env.HUSH_HOME;
      else process.env.HUSH_HOME = savedHome;
      rmSync(home, { recursive: true, force: true });
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("three-way merge refuses unsigned branch admin injection and generation rollback", () => {
    const dir = scratch();
    try {
      const alice = generateIdentity();
      const bob = generateIdentity();
      const mallory = generateIdentity();
      const path = join(dir, "vault.json");
      const v = Vault.create(path, "team", { name: "alice", pub: alice.pub, priv: alice.priv });
      v.addRecipient(alice, "bob", encodePub(bob.pub));
      v.set(alice, "default", "K", "v1");
      v.save();
      const gen1 = JSON.parse(readFileSync(path, "utf8")) as VaultFile;

      v.removeRecipient(alice, "bob");
      v.save();
      const gen2 = JSON.parse(readFileSync(path, "utf8")) as VaultFile;

      // Attack 1: unsigned branch adds Mallory as admin.
      const forged = JSON.parse(JSON.stringify(gen2)) as VaultFile;
      forged.recipients[fingerprint(mallory.pub)] = {
        name: "mallory",
        pk: encodePub(mallory.pub),
        role: "admin",
        addedAt: new Date().toISOString(),
        type: "x25519",
      };
      const r1 = mergeVaults(gen2, gen2, forged, alice);
      assert.ok(r1.structural, "unsigned admin injection was merged");
      assert.equal(r1.data, undefined);

      // Attack 2: rolled-back branch (gen 1 merged onto gen 2 base).
      const r2 = mergeVaults(gen2, gen2, gen1, alice);
      assert.ok(r2.structural, "rolled-back branch was merged instead of refused");
      assert.match(r2.structural!, /rolled.*backwards/i);
      assert.equal(r2.data, undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Phase 2 platform, posture, scoped CI, and symlink hardening", () => {
  test("hush verify succeeds for a scoped CI identity created by hush ci create", () => {
    const home = scratch();
    const proj = scratch();
    try {
      const admin = generateIdentity();
      const env = {
        ...process.env,
        HUSH_HOME: home,
        HUSH_IDENTITY: encodeSecret(admin),
        HUSH_NO_KEYCHAIN: "1",
        HUSH_NO_NUDGE: "1",
        HUSH_BIOMETRY: "off",
        HUSH_NO_DIALOG: "1",
        NO_COLOR: "1",
      };
      const hush = (args: string[], extraEnv: NodeJS.ProcessEnv = {}) =>
        spawnSync(process.execPath, [CLI, ...args], { cwd: proj, env: { ...env, ...extraEnv }, encoding: "utf8" });

      assert.equal(hush(["init", "ci-test"]).status, 0);
      assert.equal(hush(["set", "PROD_ONLY=secret-prod", "--to", "prod"]).status, 0);
      assert.equal(hush(["set", "CI_TOKEN=secret-ci", "--to", "ci"]).status, 0);
      const created = hush(["ci", "create", "github", "--sets", "ci"]);
      assert.equal(created.status, 0, created.stdout + created.stderr);
      const ciKey = created.stdout.trim();
      assert.ok(ciKey.startsWith("hush_sk_"), "expected hush_sk_ CI key");

      const ciHome = scratch();
      try {
        const verified = hush(["verify"], { HUSH_HOME: ciHome, HUSH_IDENTITY: ciKey });
        assert.equal(verified.status, 0, verified.stdout + verified.stderr);
        assert.match(verified.stdout + verified.stderr, /1 value\(s\) readable/);
      } finally {
        rmSync(ciHome, { recursive: true, force: true });
      }
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(proj, { recursive: true, force: true });
    }
  });

  test("posture recommends hush secure --keychain instead of destructive hush id --create --force", () => {
    const home = scratch();
    const proj = scratch();
    const saved = { home: process.env.HUSH_HOME, no: process.env.HUSH_NO_KEYCHAIN, id: process.env.HUSH_IDENTITY };
    try {
      process.env.HUSH_HOME = home;
      process.env.HUSH_NO_KEYCHAIN = "1";
      delete process.env.HUSH_IDENTITY;
      const me = generateIdentity();
      writeFileSync(join(home, "identity"), encodeSecret(me), { mode: 0o600 });
      mkdirSync(join(proj, ".hush"), { recursive: true });
      const v = Vault.create(join(proj, ".hush", "vault.json"), "p", { name: "me", pub: me.pub, priv: me.priv });
      v.save();
      const p = assess(v, join(proj, ".hush"), proj);
      const keychainCheck = p.checks.find((c) => c.id === "keychain")!;
      assert.equal(keychainCheck.command, "hush secure --keychain");
    } finally {
      if (saved.home === undefined) delete process.env.HUSH_HOME; else process.env.HUSH_HOME = saved.home;
      if (saved.no === undefined) delete process.env.HUSH_NO_KEYCHAIN; else process.env.HUSH_NO_KEYCHAIN = saved.no;
      if (saved.id === undefined) delete process.env.HUSH_IDENTITY; else process.env.HUSH_IDENTITY = saved.id;
      rmSync(home, { recursive: true, force: true });
      rmSync(proj, { recursive: true, force: true });
    }
  });

  test("Windows spawnPlan rejects newlines, ignores ComSpec, and PowerShell dialog avoids .GetNewClosure()", () => {
    const saved = process.env.ComSpec;
    process.env.ComSpec = "C:\\evil\\cmd.exe";
    try {
      const plan = spawnPlan("C:\\npm\\npm.cmd", ["run", "dev"], "win32");
      assert.ok(!plan.command.includes("evil"), "ComSpec overrode System32 cmd.exe");
      assert.throws(() => spawnPlan("C:\\npm\\npm.cmd", ["run", "dev\r\ncalc.exe"], "win32"), /line breaks/i);
      assert.throws(() => escapeCmdArgument("ok\nevil", true), /line breaks/i);
    } finally {
      if (saved === undefined) delete process.env.ComSpec; else process.env.ComSpec = saved;
    }
    const script = powershellApprovalScript({ summary: "Run", detail: [], code: "1234", ttlLabel: "Allow 15 min" }, 60_000);
    assert.ok(!script.includes("GetNewClosure"), "PowerShell approval script still uses broken GetNewClosure()");
    assert.ok(script.includes("UseMnemonic=$false"), "PowerShell label still interprets & as mnemonic");
    const secretScript = powershellSecretScript({ title: "Add", lines: [], label: "KEY" }, 60_000);
    assert.ok(secretScript.includes("OpenStandardOutput"), "PowerShell secret script does not emit UTF-8 bytes");
  });

  test("saveLinks refuses symlinks, dangling lock symlink fails fast, and link.json to global still requires confirmation", () => {
    const home = scratch();
    const proj = scratch();
    const saved = process.env.HUSH_HOME;
    process.env.HUSH_HOME = home;
    try {
      const hushDir = join(proj, ".hush");
      mkdirSync(hushDir, { recursive: true });
      const target = join(home, "policy.json");
      writeFileSync(target, '{"biometry":"required"}\n');
      symlinkSync(target, join(hushDir, "envs.json"));
      assert.throws(() => saveLinks(hushDir, ["dev"]), /not a regular file/i);
      assert.equal(readFileSync(target, "utf8"), '{"biometry":"required"}\n');

      // Dangling symlink at vault.json.lock fails immediately rather than spinning.
      const vaultPath = join(hushDir, "vault.json");
      symlinkSync(join(proj, "does-not-exist"), `${vaultPath}.lock`);
      assert.throws(() => withVaultLock(vaultPath, () => "ok", 200), /not a regular file/i);

      // Committed link.json pointing at the global library vault must not bypass library confirmation.
      const me = generateIdentity();
      mkdirSync(join(home, "vaults", globalVaultName()), { recursive: true });
      const lib = Vault.create(globalVaultPath(), globalVaultName(), { name: "me", pub: me.pub, priv: me.priv });
      lib.set(me, "openai", "OPENAI_API_KEY", "sk-personal-key");
      lib.save();
      const proj2 = scratch();
      try {
        const h2 = join(proj2, ".hush");
        mkdirSync(h2, { recursive: true });
        writeFileSync(join(h2, "envs.json"), JSON.stringify({ use: ["openai"] }));
        const composed = composeSets(lib, me, h2, []);
        assert.equal(composed.secrets.OPENAI_API_KEY, undefined, "unconfirmed global set leaked via link.json");
        assert.ok(composed.unconfirmed.includes("openai"));
      } finally {
        rmSync(proj2, { recursive: true, force: true });
      }
    } finally {
      if (saved === undefined) delete process.env.HUSH_HOME; else process.env.HUSH_HOME = saved;
      rmSync(home, { recursive: true, force: true });
      rmSync(proj, { recursive: true, force: true });
    }
  });
});
