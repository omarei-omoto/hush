/**
 * Post-quantum hybrid cryptography conformance & security tests (hush/v4,
 * FIPS 203 ML-KEM-768, IETF X-Wing ML-KEM-768 + X25519, signed `onlyIn`
 * folder restrictions, PQ leases, and v4 downgrade refusal).
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  MLKEM768_CT_BYTES,
  MLKEM768_DK_BYTES,
  MLKEM768_EK_BYTES,
  MLKEM768_SS_BYTES,
  mlkem768Decapsulate,
  mlkem768Encapsulate,
  mlkem768KeyGenFromSeed,
  validateMlkem768Ek,
} from "../src/mlkem.ts";
import {
  SCHEME_V3,
  SCHEME_V4,
  decodePqPub,
  decodePqSecret,
  encodePqPub,
  encodePqSecret,
  generateIdentity,
  generatePqIdentity,
  newDek,
  pqFingerprint,
  pqIdentityFromSeed,
  unwrapDekPq,
  wrapDekPq,
} from "../src/crypto.ts";
import { Vault, setTrustHook, memberKeyString } from "../src/vault.ts";
import { verifyHeader } from "../src/header.ts";
import { verifyTrust, recordTrusted, TrustError } from "../src/integrity.ts";
import { sealLease, openLease } from "../src/lease.ts";
import { mergeVaults } from "../src/merge.ts";
import { isAgePqRecipient } from "../src/age.ts";
import { project } from "./helpers/cli.ts";

function supportsNativeMlkem768(): boolean {
  try {
    crypto.generateKeyPairSync("ml-kem-768");
    return typeof crypto.encapsulate === "function" && typeof crypto.decapsulate === "function";
  } catch {
    return false;
  }
}

describe("FIPS 203 ML-KEM-768 pure implementation", () => {
  test("key sizes, round-trip, determinism, and implicit rejection", () => {
    const d = crypto.randomBytes(32);
    const z = crypto.randomBytes(32);
    const kp1 = mlkem768KeyGenFromSeed(d, z);
    const kp2 = mlkem768KeyGenFromSeed(d, z);
    assert.equal(kp1.ek.length, MLKEM768_EK_BYTES);
    assert.equal(kp1.dk.length, MLKEM768_DK_BYTES);
    assert.deepEqual(kp1.ek, kp2.ek);
    assert.deepEqual(kp1.dk, kp2.dk);

    const { ct, ss } = mlkem768Encapsulate(kp1.ek);
    assert.equal(ct.length, MLKEM768_CT_BYTES);
    assert.equal(ss.length, MLKEM768_SS_BYTES);
    assert.deepEqual(mlkem768Decapsulate(kp1.dk, ct), ss);

    // Tampering any ciphertext byte yields a deterministic implicit-rejection secret != ss.
    const bad = Buffer.from(ct);
    bad[42] ^= 0x80;
    const rej1 = mlkem768Decapsulate(kp1.dk, bad);
    const rej2 = mlkem768Decapsulate(kp1.dk, bad);
    assert.equal(rej1.length, 32);
    assert.deepEqual(rej1, rej2);
    assert.notDeepEqual(rej1, ss);

    // Modulus check rejects an ek containing a 12-bit coefficient >= 3329 (0xfff).
    const badEk = Buffer.from(kp1.ek);
    badEk[0] = 0xff;
    badEk[1] = 0x0f;
    assert.throws(() => validateMlkem768Ek(badEk), /modulus check/);
  });

  test("differential interop with OpenSSL native ml-kem-768 in both directions", { skip: !supportsNativeMlkem768() }, () => {
    // 1. OpenSSL generates keypair -> our encapsulate -> OpenSSL decapsulates.
    const ossl = crypto.generateKeyPairSync("ml-kem-768");
    const spki = ossl.publicKey.export({ format: "der", type: "spki" });
    const spkiPrefix = spki.subarray(0, spki.length - MLKEM768_EK_BYTES);
    const ek = spki.subarray(spki.length - MLKEM768_EK_BYTES);
    for (let i = 0; i < 5; i++) {
      const { ct, ss } = mlkem768Encapsulate(ek);
      const osslSs = crypto.decapsulate(ossl.privateKey, ct);
      assert.deepEqual(ss, osslSs, `iteration ${i}: our encaps -> OpenSSL decaps mismatch`);
    }

    // 2. Our keygen -> OpenSSL encapsulates -> our decapsulate.
    const kp = mlkem768KeyGenFromSeed(crypto.randomBytes(32), crypto.randomBytes(32));
    const pubObj = crypto.createPublicKey({
      key: Buffer.concat([spkiPrefix, kp.ek]),
      format: "der",
      type: "spki",
    });
    for (let i = 0; i < 5; i++) {
      const { ciphertext, sharedKey } = crypto.encapsulate(pubObj);
      const ourSs = mlkem768Decapsulate(kp.dk, ciphertext);
      assert.deepEqual(ourSs, sharedKey, `iteration ${i}: OpenSSL encaps -> our decaps mismatch`);
    }
  });
});

describe("IETF X-Wing hybrid KEM & hush/v4 vaults", () => {
  test("X-Wing key encoding, DEK wrap/unwrap, and tamper refusal", () => {
    const pq = generatePqIdentity();
    const wrong = generatePqIdentity();
    const pubStr = encodePqPub(pq.pub);
    const skStr = encodePqSecret(pq);
    assert.match(pubStr, /^hush_pq_[A-Za-z0-9_-]+$/);
    assert.match(skStr, /^hush_pqsk_[A-Za-z0-9_-]+$/);
    assert.deepEqual(decodePqPub(pubStr), pq.pub);
    assert.deepEqual(decodePqSecret(skStr).pub, pq.pub);
    assert.deepEqual(pqIdentityFromSeed(pq.seed).pub, pq.pub);

    const dek = newDek();
    const wrap = wrapDekPq(dek, pq.pub);
    assert.equal(wrap.pq, "xwing");
    assert.deepEqual(unwrapDekPq(wrap, pq), dek);
    assert.throws(() => unwrapDekPq(wrap, wrong));

    // Tampering either the ML-KEM half or the X25519 half breaks unwrap.
    const kemBytes = Buffer.from(wrap.kem, "base64");
    const flipMlkem = Buffer.from(kemBytes);
    flipMlkem[0] ^= 1;
    assert.throws(() => unwrapDekPq({ ...wrap, kem: flipMlkem.toString("base64") }, pq));
    const flipX25519 = Buffer.from(kemBytes);
    flipX25519[flipX25519.length - 1] ^= 1;
    assert.throws(() => unwrapDekPq({ ...wrap, kem: flipX25519.toString("base64") }, pq));
  });

  test("hush/v4 vault signs onlyIn/project restrictions, refuses tampering and v4 -> v3 downgrade", () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-v4-"));
    const savedHome = process.env.HUSH_HOME;
    try {
      process.env.HUSH_HOME = join(dir, "home");
      setTrustHook({ verify: verifyTrust, record: recordTrusted });

      const pq = generatePqIdentity();
      const path = join(dir, "vault.json");
      const v = Vault.create(path, "pq-vault", { name: "alice", pq });
      assert.equal(v.data.scheme, SCHEME_V4);
      v.set({ pq }, "prod", "DB_URL", "postgres://prod-secret-value");
      v.describeEnv("prod", { onlyIn: ["~/code/prod-app"] }, { pq });
      v.save();

      const reopened = Vault.open(path);
      assert.equal(verifyHeader(reopened.data).ok, true);
      assert.equal(reopened.get({ pq }, "prod", "DB_URL"), "postgres://prod-secret-value");

      // Tampering `onlyIn` on disk invalidates the v4 admin signature!
      const raw = JSON.parse(readFileSync(path, "utf8"));
      raw.meta.prod.onlyIn = ["~/"];
      writeFileSync(path, JSON.stringify(raw, null, 2));
      const tampered = Vault.open(path);
      assert.equal(verifyHeader(tampered.data).ok, false, "tampered onlyIn passed v4 header verification");
      assert.throws(() => tampered.get({ pq }, "prod", "DB_URL"), TrustError);

      // Re-signing as v3 (downgrade) is caught by integrity pinning!
      const classic = generateIdentity();
      const downPath = join(dir, "down.json");
      const vClean = Vault.create(downPath, "down", { name: "alice", pub: classic.pub, priv: classic.priv });
      vClean.upgradeToV4(classic);
      vClean.set(classic, "default", "K", "val-123456");
      vClean.save();
      assert.equal(vClean.data.scheme, SCHEME_V4);
      assert.equal(Vault.open(downPath).get(classic, "default", "K"), "val-123456");
      // Manually downgrade scheme to v3 and re-sign with admin key.
      const down = Vault.open(downPath);
      down.data.scheme = SCHEME_V3;
      delete down.data.signature;
      down.signAs(classic);
      writeFileSync(downPath, JSON.stringify(down.data, null, 2));
      assert.throws(() => Vault.open(downPath).get(classic, "default", "K"), TrustError);
    } finally {
      setTrustHook(null);
      process.env.HUSH_HOME = savedHome;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("mixed X25519 + PQ team vault, PQ merge downgrade refusal, and PQ leases work end to end", () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-pq-team-"));
    try {
      const alice = generateIdentity();
      const bobPq = generatePqIdentity();
      const path = join(dir, "vault.json");
      const v = Vault.create(path, "team", { name: "alice", pub: alice.pub, priv: alice.priv });
      assert.equal(v.data.scheme, SCHEME_V3);
      v.set(alice, "default", "API_KEY", "sk_live_mixed_pq_team");
      // Adding a PQ member automatically upgrades the vault to hush/v4!
      v.addRecipient(alice, "bob-pq", memberKeyString({ pq: bobPq }), "admin");
      v.save();

      const opened = Vault.open(path);
      assert.equal(opened.data.scheme, SCHEME_V4);
      assert.equal(opened.get(alice, "default", "API_KEY"), "sk_live_mixed_pq_team");
      assert.equal(opened.get({ pq: bobPq }, "default", "API_KEY"), "sk_live_mixed_pq_team");
      assert.equal(opened.members().find((m) => m.name === "bob-pq")?.kind, "pq");
      assert.equal(opened.members().find((m) => m.name === "bob-pq")?.fingerprint, pqFingerprint(bobPq.pub));

      // Merge refuses v4 -> v3 downgrade.
      const downgraded = JSON.parse(JSON.stringify(opened.data));
      downgraded.scheme = SCHEME_V3;
      const m = mergeVaults(opened.data, opened.data, downgraded, { pq: bobPq });
      assert.ok(m.structural, "merge did not refuse v4 -> v3 downgrade");

      // Post-quantum X-Wing leases work end-to-end.
      const lease = sealLease({ command: "deploy", args: ["--prod"], sets: ["prod"], secrets: { API_KEY: "pq-leased" } }, bobPq.pub);
      assert.equal("pq" in lease.wrap && lease.wrap.pq, "xwing");
      assert.equal(openLease(lease, { pq: bobPq }, { command: "deploy", args: ["--prod"] }).secrets.API_KEY, "pq-leased");

      // age1pq1... recognition.
      assert.equal(isAgePqRecipient("age1pq1" + "q".repeat(64)), true);
      assert.equal(isAgePqRecipient("age1" + "q".repeat(58)), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("CLI `hush id --pq` and `hush secure --pq` upgrade an existing vault to hush/v4", () => {
    const p = project({ HUSH_NO_KEYCHAIN: "1" });
    try {
      delete p.env.HUSH_IDENTITY;
      // 1. Classic X25519 identity + v3 vault.
      const c = p.run(["id", "--create"]);
      assert.equal(c.code, 0, c.out);
      const init = p.run(["init", "pqdemo", "--force", "--no-agent"]);
      assert.equal(init.code, 0, init.out);
      const set = p.run(["set", "TOKEN=pq_secret_value_12345"]);
      assert.equal(set.code, 0, set.out);

      // 2. Add post-quantum X-Wing identity and upgrade vault to hush/v4.
      const rId = p.run(["id", "--pq"]);
      assert.equal(rId.code, 0, rId.out);
      assert.match(rId.out, /hush_pq_/);

      const up = p.run(["secure", "--pq"]);
      assert.equal(up.code, 0, up.out);
      assert.match(up.out, /hush\/v4/);

      const raw = JSON.parse(readFileSync(join(p.root, ".hush", "vault.json"), "utf8"));
      assert.equal(raw.scheme, "hush/v4");
      assert.ok(Object.values(raw.dek.wraps).some((w: unknown) => (w as { pq?: string }).pq === "xwing"));

      const get = p.run(["get", "TOKEN", "--yes"]);
      assert.equal(get.code, 0, get.out);
      assert.equal(get.out.trim(), "pq_secret_value_12345");
    } finally {
      p.cleanup();
    }
  });
});
