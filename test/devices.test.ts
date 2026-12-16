/**
 * Global Trusted Devices Mesh — network scope enforcement, Ed25519 peer
 * authentication, encrypted global library sync & 3-way merge, cross-device
 * biometric unlock & revocation, and background service rendering.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { encodeSecret, encodeSpk, encodePub, generateIdentity, generatePqIdentity, encodePqSecret } from "../src/crypto.ts";
import {
  DEFAULT_MESH_PORT,
  DeviceMeshServer,
  MAX_UNLOCK_TTL_SECONDS,
  activeMeshUnlock,
  assertPeerUrl,
  assertPrivatePeerUrl,
  classifyRemoteIp,
  decodePairingCode,
  defaultDeviceName,
  detectAllPrivateIPv4s,
  detectLanIPv4,
  devicesOverview,
  encodePairingCode,
  hasMeshPeerApprovers,
  issueMeshUnlockGrant,
  joinDeviceMesh,
  loadMeshState,
  lockMeshDevices,
  meshDeviceId,
  meshSigner,
  meshTransportKey,
  openMeshEnvelope,
  orderedPeerUrls,
  pairingSafetyCode,
  preferredVaultPubKey,
  probeLocalMeshControl,
  qrToSvgDataUri,
  removeTrustedDeviceRecord,
  requestLocalControlPairing,
  requestMeshPeerApproval,
  saveTrustedDevice,
  sealMeshEnvelope,
  setMeshNotifyUrl,
  setRequireRemoteUnlock,
  signMeshRequest,
  stopLocalControlPairing,
  syncWithDevices,
  triggerBackgroundMeshSync,
  verifyMeshRequest,
  verifyMeshUnlockGrant,
} from "../src/devices.ts";
import { clearApprovalCache, requestApproval } from "../src/approval.ts";
import { globalVaultPath, openGlobal } from "../src/library.ts";
import { Vault } from "../src/vault.ts";
import {
  installDevicesDaemon,
  resolveHushInvocation,
  uninstallDevicesDaemon,
  DEVICES_LAUNCHD_LABEL,
  DEVICES_SYSTEMD_SERVICE,
} from "../src/daemon.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.ts");

function withMachineEnv<T>(env: { home: string; identity: string; pqIdentity?: string }, fn: () => Promise<T>): Promise<T> {
  const prev = {
    HUSH_HOME: process.env.HUSH_HOME,
    HUSH_IDENTITY: process.env.HUSH_IDENTITY,
    HUSH_NO_KEYCHAIN: process.env.HUSH_NO_KEYCHAIN,
    HUSH_BIOMETRY: process.env.HUSH_BIOMETRY,
    HUSH_NO_DIALOG: process.env.HUSH_NO_DIALOG,
  };
  process.env.HUSH_HOME = env.home;
  process.env.HUSH_IDENTITY = env.identity;
  process.env.HUSH_NO_KEYCHAIN = "1";
  delete process.env.HUSH_BIOMETRY;
  delete process.env.HUSH_NO_DIALOG;
  return fn().finally(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
}

describe("trusted devices — network scope & SSRF boundaries", () => {
  test("classifyRemoteIp admits loopback, Tailnet, and RFC1918 LAN; blocks public IPs and cloud metadata", () => {
    assert.equal(classifyRemoteIp("127.0.0.1"), "loopback");
    assert.equal(classifyRemoteIp("::1"), "loopback");
    assert.equal(classifyRemoteIp("::ffff:127.0.0.1"), "loopback");

    assert.equal(classifyRemoteIp("100.64.0.1"), "tailnet");
    assert.equal(classifyRemoteIp("100.127.255.254"), "tailnet");
    assert.equal(classifyRemoteIp("::ffff:100.88.12.34"), "tailnet");
    assert.equal(classifyRemoteIp("fd7a:115c:a1e0::1"), "tailnet");

    assert.equal(classifyRemoteIp("192.168.1.42"), "lan");
    assert.equal(classifyRemoteIp("10.0.0.5"), "lan");
    assert.equal(classifyRemoteIp("172.16.0.1"), "lan");
    assert.equal(classifyRemoteIp("172.31.255.1"), "lan");
    assert.equal(classifyRemoteIp("::ffff:192.168.0.9"), "lan");
    assert.equal(classifyRemoteIp("fe80::1%en0"), "lan");

    // Public Internet & cloud metadata (169.254.0.0/16) must ALWAYS be rejected.
    assert.equal(classifyRemoteIp("8.8.8.8"), null);
    assert.equal(classifyRemoteIp("1.1.1.1"), null);
    assert.equal(classifyRemoteIp("100.63.255.255"), null);
    assert.equal(classifyRemoteIp("100.128.0.1"), null);
    assert.equal(classifyRemoteIp("172.32.0.1"), null);
    assert.equal(classifyRemoteIp("169.254.169.254"), null);
    assert.equal(classifyRemoteIp(undefined), null);
  });

  test("assertPrivatePeerUrl accepts Tailnet/LAN/loopback and refuses public hosts or metadata SSRF", () => {
    assert.deepEqual(assertPrivatePeerUrl("https://mac.tail123.ts.net:8790/extra"), {
      url: "https://mac.tail123.ts.net:8790",
      scope: "tailnet",
    });
    assert.deepEqual(assertPrivatePeerUrl("http://192.168.1.20:8790"), {
      url: "http://192.168.1.20:8790",
      scope: "lan",
    });
    assert.deepEqual(assertPrivatePeerUrl("http://127.0.0.1:8790"), {
      url: "http://127.0.0.1:8790",
      scope: "lan",
    });
    assert.throws(() => assertPrivatePeerUrl("https://attacker.example.com:8790"), /public host/i);
    assert.throws(() => assertPrivatePeerUrl("http://169.254.169.254/latest/meta-data"), /public host/i);
    assert.throws(() => assertPrivatePeerUrl("http://user:pass@192.168.1.5:8790"), /credentials/i);
  });

  test("qrToSvgDataUri emits a valid CSP-safe SVG data URI and network info helpers succeed", () => {
    const uri = qrToSvgDataUri("https://mac.taildemo.ts.net:8790/approve#pair=abc");
    assert.ok(uri.startsWith("data:image/svg+xml;base64,"));
    const decoded = Buffer.from(uri.slice("data:image/svg+xml;base64,".length), "base64").toString("utf8");
    assert.ok(decoded.startsWith("<svg "));
    assert.ok(decoded.includes("</svg>"));
    assert.equal(typeof defaultDeviceName(), "string");
    assert.ok(DEFAULT_MESH_PORT > 1024);
    const lan = detectLanIPv4();
    assert.ok(lan === null || classifyRemoteIp(lan) === "lan");
  });
});

describe("trusted devices — crypto signatures, replay defense & unlock grants", () => {
  test("pairing codes round-trip and reject tampered or public URLs", () => {
    const id = generateIdentity();
    const signer = meshSigner(id);
    const spk = encodeSpk(signer.spk);
    const code = encodePairingCode({
      u: "https://box.tail00.ts.net:8790",
      s: "a".repeat(43),
      k: spk,
      n: "MacBook",
      sc: "tailnet",
    });
    assert.ok(code.startsWith("hushdev1:"));
    const decoded = decodePairingCode(code);
    assert.equal(decoded.u, "https://box.tail00.ts.net:8790");
    assert.equal(decoded.k, spk);
    assert.equal(decoded.n, "MacBook");
    assert.throws(() => decodePairingCode("bad:123"), /hushdev1:/);
    const publicCode = encodePairingCode({
      u: "https://evil.example.com:8790",
      s: "a".repeat(43),
      k: spk,
      n: "Evil",
      sc: "lan",
    });
    assert.throws(() => decodePairingCode(publicCode), /public host/i);
  });

  test("Ed25519 request signatures reject unknown peers, modified bodies, and replayed nonces", () => {
    const idA = generateIdentity();
    const idB = generateIdentity();
    const signerA = meshSigner(idA);
    const signerB = meshSigner(idB);
    const spkA = encodeSpk(signerA.spk);
    const spkB = encodeSpk(signerB.spk);
    const trusted = [
      {
        id: meshDeviceId(spkB),
        name: "pc-b",
        spk: spkB,
        pk: preferredVaultPubKey(idB),
        url: "http://127.0.0.1:9999",
        scope: "lan" as const,
        pairedAt: new Date().toISOString(),
      },
    ];
    const nonces = new Map<string, number>();
    const body = JSON.stringify({ hello: "world" });
    const headers = signMeshRequest(signerB, "POST", "/mesh/vault", body);

    const ok = verifyMeshRequest(headers, "POST", "/mesh/vault", body, trusted, spkA, nonces);
    assert.equal(ok.ok, true);

    // Exact replay with same nonce is rejected.
    const replay = verifyMeshRequest(headers, "POST", "/mesh/vault", body, trusted, spkA, nonces);
    assert.equal(replay.ok, false);

    // Tampered body with fresh nonce is rejected.
    const headers2 = signMeshRequest(signerB, "POST", "/mesh/vault", body);
    const tampered = verifyMeshRequest(headers2, "POST", "/mesh/vault", '{"hello":"tampered"}', trusted, spkA, nonces);
    assert.equal(tampered.ok, false);

    // Unknown signer is rejected.
    const idC = generateIdentity();
    const headersC = signMeshRequest(meshSigner(idC), "GET", "/mesh/ping", "");
    const unknown = verifyMeshRequest(headersC, "GET", "/mesh/ping", "", trusted, spkA, nonces);
    assert.equal(unknown.ok, false);
  });

  test("MeshUnlockGrant verification enforces Ed25519 signature, bounded TTL, trust list, and revocation", () => {
    const idA = generateIdentity();
    const idB = generateIdentity();
    const signerA = meshSigner(idA);
    const signerB = meshSigner(idB);
    const spkA = encodeSpk(signerA.spk);
    const spkB = encodeSpk(signerB.spk);

    const trustedOnB = [
      {
        id: meshDeviceId(spkA),
        name: "mac-a",
        spk: spkA,
        pk: preferredVaultPubKey(idA),
        url: "http://127.0.0.1:8790",
        scope: "lan" as const,
        pairedAt: new Date().toISOString(),
      },
    ];

    const grant = issueMeshUnlockGrant(signerA, { issuedBy: "mac-a", scope: "lan", via: "biometry", ttlSeconds: 900 });
    assert.equal(verifyMeshUnlockGrant(grant, trustedOnB, spkB, []).ok, true);

    // Revoked grant ID fails immediately.
    assert.equal(verifyMeshUnlockGrant(grant, trustedOnB, spkB, [grant.grantId]).ok, false);

    // Removing the issuing device from trusted list invalidates its grant immediately.
    assert.equal(verifyMeshUnlockGrant(grant, [], spkB, []).ok, false);

    // Tampered expiry fails signature check.
    const stretched = { ...grant, expiresAt: grant.expiresAt + 60_000 };
    assert.equal(verifyMeshUnlockGrant(stretched, trustedOnB, spkB, []).ok, false);

    // Over-long TTL (> 1 hour) is refused even if someone forged the struct.
    const tooLong = { ...grant, expiresAt: grant.issuedAt + (MAX_UNLOCK_TTL_SECONDS + 120) * 1000 };
    assert.equal(verifyMeshUnlockGrant(tooLong, trustedOnB, spkB, []).ok, false);

    // Expired grant fails.
    assert.equal(verifyMeshUnlockGrant(grant, trustedOnB, spkB, [], grant.expiresAt + 1).ok, false);

    // requireRemoteUnlock blocks self-signed biometry grants on headless boxes,
    // while still allowing remote trusted devices AND passkey (UV=1) grants.
    const selfBioGrant = issueMeshUnlockGrant(signerB, { issuedBy: "mac-mini", scope: "tailnet", via: "biometry", ttlSeconds: 900 });
    assert.equal(verifyMeshUnlockGrant(selfBioGrant, trustedOnB, spkB, [], Date.now(), { requireRemoteUnlock: true }).ok, false);
    const selfPasskeyGrant = issueMeshUnlockGrant(signerB, { issuedBy: "Pixel 9", scope: "tailnet", via: "passkey", ttlSeconds: 900 });
    assert.equal(verifyMeshUnlockGrant(selfPasskeyGrant, trustedOnB, spkB, [], Date.now(), { requireRemoteUnlock: true }).ok, true);
    assert.equal(verifyMeshUnlockGrant(grant, trustedOnB, spkB, [], Date.now(), { requireRemoteUnlock: true }).ok, true);
  });

  test("E2E LAN envelope encryption (hush/mesh-box/v1) and 6-digit safety codes protect metadata and reject tampering", () => {
    const idA = generateIdentity();
    const idB = generateIdentity();
    const xA = meshTransportKey(idA);
    const xB = meshTransportKey(idB);
    const xpkB = encodePub(xB.pub);

    const secretPayload = JSON.stringify({ env: "stripe", key: "STRIPE_SECRET_KEY" });
    const box = sealMeshEnvelope(secretPayload, xpkB, "vault-post:test");
    assert.ok(!JSON.stringify(box).includes("STRIPE_SECRET_KEY"), "envelope must hide metadata from LAN sniffers");
    assert.equal(openMeshEnvelope(box, xB, "vault-post:test"), secretPayload);

    // Wrong AAD, wrong recipient, or tampered ciphertext all fail.
    assert.throws(() => openMeshEnvelope(box, xB, "vault-post:wrong"));
    assert.throws(() => openMeshEnvelope(box, xA, "vault-post:test"));
    assert.throws(() => openMeshEnvelope({ ...box, ct: "AAAA" + box.ct.slice(4) }, xB, "vault-post:test"));

    // 6-digit safety code is deterministic and changes on key/secret mismatch.
    const spkA = encodeSpk(meshSigner(idA).spk);
    const spkB = encodeSpk(meshSigner(idB).spk);
    const code1 = pairingSafetyCode(spkA, spkB, "s".repeat(43));
    const code2 = pairingSafetyCode(spkA, spkB, "s".repeat(43));
    assert.match(code1, /^\d{3} \d{3}$/);
    assert.equal(code1, code2);
    assert.notEqual(code1, pairingSafetyCode(spkA, spkB, "t".repeat(43)));
  });

  test("meshTransportKey is deterministic per software identity and unique across identities", () => {
    const idA = generateIdentity();
    const idB = generateIdentity();
    const x1 = meshTransportKey(idA);
    const x2 = meshTransportKey(idA);
    const xB = meshTransportKey(idB);
    assert.equal(encodePub(x1.pub), encodePub(x2.pub));
    assert.notEqual(encodePub(x1.pub), encodePub(xB.pub));
  });

  test("pairing codes reject corrupted base64, short secrets, and malformed xpk", () => {
    const id = generateIdentity();
    const spk = encodeSpk(meshSigner(id).spk);
    assert.throws(() => decodePairingCode("hushdev1:!!!not-json!!!"), /decoded|corrupted/i);
    const shortSecret = encodePairingCode({ u: "http://127.0.0.1:8790", s: "short", k: spk, n: "box", sc: "lan" });
    assert.throws(() => decodePairingCode(shortSecret), /incomplete|corrupted/i);
    const badXpk = encodePairingCode({ u: "http://127.0.0.1:8790", s: "s".repeat(43), k: spk, x: "not_a_key", n: "box", sc: "lan" });
    assert.throws(() => decodePairingCode(badXpk), /public key/i);
  });

  test("5-strike pairing lockout burns the pairing session after 5 invalid HMAC attempts", async () => {
    const home = mkdtempSync(join(tmpdir(), "hush-mesh-lockout-"));
    const idHost = generateIdentity();
    const idJoiner = generateIdentity();
    const prev = { HUSH_HOME: process.env.HUSH_HOME, HUSH_IDENTITY: process.env.HUSH_IDENTITY, HUSH_NO_KEYCHAIN: process.env.HUSH_NO_KEYCHAIN };
    process.env.HUSH_HOME = home;
    process.env.HUSH_IDENTITY = encodeSecret(idHost);
    process.env.HUSH_NO_KEYCHAIN = "1";
    const { DeviceMeshServer } = await import("../src/devices.ts");
    const srv = new DeviceMeshServer({ host: "127.0.0.1", port: 0, name: "host", noTls: true, onApproveJoin: async () => true });
    try {
      await srv.listen();
      const sess = srv.startPairing({ ttlMs: 60_000 });
      const hostOrigin = decodePairingCode(sess.computerCode).u;
      const hostSpk = decodePairingCode(sess.computerCode).k;
      const jSigner = meshSigner(idJoiner);
      const jSpk = encodeSpk(jSigner.spk);
      const jXpk = encodePub(meshTransportKey(idJoiner).pub);
      const jPk = preferredVaultPubKey(idJoiner);

      for (let i = 0; i < 5; i++) {
        const joinNonce = `nonce-${i}-0123456789abcdef`;
        const popSig = jSigner.sign(Buffer.from(`hush/mesh-join-pop/v2\n${hostSpk}\n${jSpk}\n${jXpk}\n${jPk}\n${joinNonce}`, "utf8")).toString("base64url");
        const r = await fetch(`${hostOrigin}/mesh/join`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ joinNonce, name: "attacker", spk: jSpk, xpk: jXpk, pk: jPk, url: "", hmac: "wrong-hmac", popSig }),
        });
        assert.equal(r.status, 403);
      }
      assert.equal(srv.currentPairing(), null, "pairing session must auto-burn after 5 failed HMAC attempts");
    } finally {
      await srv.close();
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("trusted devices — end-to-end pairing, encrypted sync, biometric unlock & revocation", () => {
  test("two computers pair, sync global keys bidirectionally, unlock via bio-auth on one, lock all, and revoke cleanly", async () => {
    const rootTmp = mkdtempSync(join(tmpdir(), "hush-mesh-e2e-"));
    const homeA = join(rootTmp, "home-a");
    const homeB = join(rootTmp, "home-b");
    mkdirSync(homeA, { recursive: true });
    mkdirSync(homeB, { recursive: true });

    const idA = generateIdentity();
    const idB = generateIdentity();
    const pqB = generatePqIdentity();
    const secA = encodeSecret(idA);
    const secB = encodeSecret(idB);
    const envB = { home: homeB, identity: secB, pqIdentity: encodePqSecret(pqB) };

    // Run Machine A in its own OS process with its own HUSH_HOME & HUSH_IDENTITY,
    // exercising real two-machine TCP communication with zero shared process.env.
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
    const hostScript = `
      import { createInterface } from "node:readline";
      import { mkdirSync } from "node:fs";
      import { dirname } from "node:path";
      import { DeviceMeshServer, unlockMeshDevices, lockMeshDevices, revokeDevice, devicesOverview, loadTrustedDevices, loadMeshState } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "devices.ts")).href)};
      import { globalVaultPath, openGlobal } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "library.ts")).href)};
      import { requireIdentity } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "identity.ts")).href)};
      import { Vault } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "vault.ts")).href)};

      const id = requireIdentity();
      const gPath = globalVaultPath();
      mkdirSync(dirname(gPath), { recursive: true });
      const v = Vault.create(gPath, "global", { name: "mac-a", pub: id.pub, priv: id.priv });
      v.set(id, "openai", "OPENAI_API_KEY", "sk-openai-from-mac-a");
      v.save();

      let allowJoin = false;
      const server = new DeviceMeshServer({
        host: "127.0.0.1",
        port: 0,
        name: "mac-a",
        noTls: true,
        onApproveJoin: async () => allowJoin,
        onPeerApprove: async (req) => ({
          decision: "once",
          via: "biometry",
          device: "mac-a",
          note: "Touch ID approved " + req.action + " on mac-a",
        }),
      });
      await server.listen();
      const session = server.startPairing({ ttlMs: 120_000 });
      process.stdout.write(JSON.stringify({ ready: true, session }) + "\\n");

      const rl = createInterface({ input: process.stdin });
      for await (const line of rl) {
        if (!line.trim()) continue;
        const cmd = JSON.parse(line);
        try {
          if (cmd.op === "allow-join") {
            allowJoin = true;
            process.stdout.write(JSON.stringify({ ok: true }) + "\\n");
          } else if (cmd.op === "set-stripe") {
            const va = openGlobal();
            va.set(id, "stripe", "STRIPE_KEY", "sk_test_from_a");
            va.save();
            process.stdout.write(JSON.stringify({ ok: true }) + "\\n");
          } else if (cmd.op === "read-keys") {
            const va = openGlobal();
            process.stdout.write(JSON.stringify({
              ok: true,
              stripe: va.get(id, "stripe", "STRIPE_KEY"),
              anthropic: va.get(id, "anthropic", "ANTHROPIC_KEY"),
              gen: va.data.dek.generation,
            }) + "\\n");
          } else if (cmd.op === "unlock") {
            const un = await unlockMeshDevices({ ttlSeconds: 900, deviceName: "mac-a", authenticateFn: async () => "ok" });
            const ov = await devicesOverview(server);
            process.stdout.write(JSON.stringify({ ok: un.ok, unlock: ov.unlock }) + "\\n");
          } else if (cmd.op === "lock") {
            await lockMeshDevices();
            process.stdout.write(JSON.stringify({ ok: true }) + "\\n");
          } else if (cmd.op === "revoke") {
            const genBefore = openGlobal().data.dek.generation;
            const rev = await revokeDevice("pc-b", "computer");
            const genAfter = openGlobal().data.dek.generation;
            process.stdout.write(JSON.stringify({
              ok: true,
              rev,
              genBefore,
              genAfter,
              remaining: loadTrustedDevices().length,
              revokedCount: loadMeshState().revoked.length,
            }) + "\\n");
          } else if (cmd.op === "close") {
            await server.close();
            process.stdout.write(JSON.stringify({ ok: true }) + "\\n");
            process.exit(0);
          }
        } catch (err) {
          process.stdout.write(JSON.stringify({ ok: false, error: err.message }) + "\\n");
        }
      }
    `;

    const hostProc = spawn(process.execPath, ["--input-type=module", "-e", hostScript], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HOME: homeA,
        HUSH_HOME: homeA,
        HUSH_IDENTITY: secA,
        HUSH_NO_KEYCHAIN: "1",
        NO_COLOR: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const lines: string[] = [];
    const waiters: ((line: string) => void)[] = [];
    let buf = "";
    let stderr = "";
    hostProc.stderr!.on("data", (c) => (stderr += c.toString()));
    hostProc.stdout!.on("data", (c) => {
      buf += c.toString();
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        const w = waiters.shift();
        if (w) w(line);
        else lines.push(line);
      }
    });
    const nextMsg = <T>(): Promise<T> =>
      new Promise<string>((resolve, reject) => {
        if (lines.length) return resolve(lines.shift()!);
        const t = setTimeout(() => reject(new Error(`host process timed out; stderr:\n${stderr}`)), 15_000);
        waiters.push((line) => {
          clearTimeout(t);
          resolve(line);
        });
      }).then((s) => JSON.parse(s) as T);
    const rpc = async <T>(op: string): Promise<T> => {
      hostProc.stdin!.write(JSON.stringify({ op }) + "\n");
      return nextMsg<T>();
    };

    try {
      const init = await nextMsg<{ ready: boolean; session: { computerCode: string; phoneQrDataUri: string } }>();
      assert.equal(init.ready, true);
      const session = init.session;
      assert.ok(session.computerCode.startsWith("hushdev1:"));
      assert.ok(session.phoneQrDataUri.startsWith("data:image/svg+xml;base64,"));

      // Browser Origin header on /mesh/* must be rejected with 403 (anti-CSRF / DNS-rebinding).
      const hostOrigin = decodePairingCode(session.computerCode).u;
      const crossOrigin = await fetch(`${hostOrigin}/mesh/join`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: "{}",
      });
      assert.equal(crossOrigin.status, 403);

      // Missing proof-of-possession signature is refused.
      const noPop = await fetch(`${hostOrigin}/mesh/join`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ joinNonce: "n".repeat(24), name: "bad", spk: encodeSpk(meshSigner(idB).spk), xpk: encodePub(meshTransportKey(idB).pub), pk: preferredVaultPubKey(idB), url: "", hmac: "bad" }),
      });
      assert.equal(noPop.status, 400);

      // Seed a separate pre-existing local global vault on Machine B so we verify
      // automatic pre-join backup + local secret preservation!
      await withMachineEnv(envB, async () => {
        const gPathB = globalVaultPath();
        mkdirSync(dirname(gPathB), { recursive: true });
        const vb0 = Vault.create(gPathB, "global", { name: "pc-b-old", pub: idB.pub, priv: idB.priv });
        vb0.set(idB, "localonly", "LOCAL_PREJOIN_KEY", "preserved_before_join");
        vb0.save();
      });

      // Denied join on Host must fail cleanly without adding Machine B.
      await withMachineEnv(envB, async () => {
        await assert.rejects(() => joinDeviceMesh(session.computerCode, { name: "pc-b" }), /denied/i);
      });

      // Now Host approves the join!
      assert.equal((await rpc<{ ok: boolean }>("allow-join")).ok, true);
      const joined = await withMachineEnv(envB, async () => {
        return await joinDeviceMesh(session.computerCode, { name: "pc-b" });
      });
      assert.equal(joined.hostName, "mac-a");
      assert.match(joined.safetyCode, /^\d{3} \d{3}$/);
      assert.ok(joined.backupPath && existsSync(joined.backupPath), "existing local library must be backed up before adoption");

      // Machine B can decrypt BOTH Machine A's secret AND its own preserved pre-join secret!
      await withMachineEnv(envB, async () => {
        const vb = openGlobal();
        assert.ok(vb, "Machine B should now have a synced global library vault");
        assert.equal(vb!.get(idB, "openai", "OPENAI_API_KEY"), "sk-openai-from-mac-a");
        assert.equal(vb!.get(idB, "localonly", "LOCAL_PREJOIN_KEY"), "preserved_before_join");
        assert.equal(hasMeshPeerApprovers(), true);
        // Notify URL & strict remote unlock helpers work cleanly.
        assert.equal(setMeshNotifyUrl("https://ntfy.sh/hush-test-topic"), "https://ntfy.sh/hush-test-topic");
        assert.throws(() => setMeshNotifyUrl("http://evil.example.com/topic"), /https/i);
        assert.equal(setMeshNotifyUrl(null), null);
        assert.equal(setRequireRemoteUnlock(true).requireRemoteUnlock, true);
        assert.equal(setRequireRemoteUnlock(false).requireRemoteUnlock, undefined);
      });

      // Both machines edit DIFFERENT secrets concurrently — and we ALSO fire an overlapping
      // background sync right before the local edit to prove serialized 3-way sync never
      // loses or deletes a newly added key!
      assert.equal((await rpc<{ ok: boolean }>("set-stripe")).ok, true);
      await withMachineEnv(envB, async () => {
        const bgSync = triggerBackgroundMeshSync();
        const vb = openGlobal()!;
        vb.set(idB, "anthropic", "ANTHROPIC_KEY", "sk-ant-from-b");
        vb.save();

        const [syncRes] = await Promise.all([syncWithDevices(), bgSync]);
        assert.deepEqual(syncRes.synced, ["mac-a"]);
        assert.equal(syncRes.errors.length, 0);

        const vbAfter = openGlobal()!;
        assert.equal(vbAfter.get(idB, "stripe", "STRIPE_KEY"), "sk_test_from_a");
        assert.equal(vbAfter.get(idB, "anthropic", "ANTHROPIC_KEY"), "sk-ant-from-b");
      });

      // Machine A also received Machine B's new key via bidirectional push!
      const keysOnA = await rpc<{ ok: boolean; stripe: string; anthropic: string }>("read-keys");
      assert.equal(keysOnA.ok, true);
      assert.equal(keysOnA.stripe, "sk_test_from_a");
      assert.equal(keysOnA.anthropic, "sk-ant-from-b");

      // --- Cross-device biometric unlock ---
      // 1. Machine A bio-auths once -> unlocks mesh for 15m!
      const unlockedA = await rpc<{ ok: boolean; unlock: { active: boolean; by: string } | null }>("unlock");
      assert.equal(unlockedA.ok, true);
      assert.equal(unlockedA.unlock?.active, true);
      assert.equal(unlockedA.unlock?.by, "mac-a");

      // 2. On Machine B (with NO local biometry!), `requestApproval` for "run" succeeds via Machine A's biometric grant!
      await withMachineEnv(envB, async () => {
        clearApprovalCache();
        const found = await activeMeshUnlock();
        assert.ok(found, "Machine B should pull Machine A's signed biometric unlock over LAN/Tailnet");
        assert.equal(found!.deviceName, "mac-a");

        const runAp = await requestApproval(
          homeB,
          {
            action: "run",
            summary: "Run: npm test",
            scope: "run:default",
            ttlSeconds: 900,
            biometry: "required",
            sessionGrant: false,
          },
          { authenticate: async () => "unavailable", platform: () => "linux", resolveDialogProgram: () => null },
        );
        assert.equal(runAp.decision, "once");
        assert.equal(runAp.via, "biometry");
        assert.match(runAp.note ?? "", /mac-a/);

        // 3. Plaintext "reveal" is NEVER auto-approved by cross-device unlock!
        const revAp = await requestApproval(
          homeB,
          {
            action: "reveal",
            summary: "Reveal OPENAI_API_KEY",
            scope: "reveal:openai/OPENAI_API_KEY",
            ttlSeconds: 900,
            biometry: "required",
            sessionGrant: false,
            noRelay: true,
          },
          { authenticate: async () => "unavailable", platform: () => "linux", resolveDialogProgram: () => null },
        );
        assert.equal(revAp.decision, "deny");
      });

      // 4. Machine A clicks "Lock all" -> Machine B is locked and falls back to live peer approval!
      assert.equal((await rpc<{ ok: boolean }>("lock")).ok, true);
      await withMachineEnv(envB, async () => {
        clearApprovalCache();
        await lockMeshDevices();
        assert.equal(await activeMeshUnlock(), null);

        const live = await requestMeshPeerApproval(
          { action: "run", summary: "Run: npm run dev", detail: [], code: "1234", ttlSeconds: null, biometry: true },
          5000,
        );
        assert.ok(live);
        assert.equal(live!.decision, "once");
        assert.equal(live!.via, "biometry");
        assert.equal(live!.device, "mac-a");

        // Spoofed/relayed unlock push (Machine B pushing a grant signed by a third key C) must be rejected 403!
        const idC = generateIdentity();
        const spoofGrant = issueMeshUnlockGrant(meshSigner(idC), { issuedBy: "other", scope: "lan", via: "biometry", ttlSeconds: 900 });
        const pushBody = JSON.stringify({ grant: spoofGrant });
        const spoofRes = await fetch(`${hostOrigin}/mesh/unlock`, {
          method: "POST",
          headers: { "content-type": "application/json", ...signMeshRequest(meshSigner(idB), "POST", "/mesh/unlock", pushBody) },
          body: pushBody,
        });
        assert.equal(spoofRes.status, 403);
      });

      // 5. Revoke Machine B on Machine A -> removes from trusted list AND re-keys global vault!
      const rev = await rpc<{
        ok: boolean;
        rev: { removed: string; kind: string; reEncrypted: number };
        genBefore: number;
        genAfter: number;
        remaining: number;
        revokedCount: number;
      }>("revoke");
      assert.equal(rev.ok, true);
      assert.equal(rev.rev.removed, "pc-b");
      assert.equal(rev.rev.kind, "computer");
      assert.ok(rev.rev.reEncrypted >= 3, "should re-seal all global secrets under a fresh DEK");
      assert.equal(rev.remaining, 0);
      assert.ok(rev.genAfter > rev.genBefore, "DEK generation must advance on device revocation");
      assert.ok(rev.revokedCount >= 1);

      // Record/remove helper direct check
      await withMachineEnv(envB, async () => {
        const fakeSpk = encodeSpk(meshSigner(generateIdentity()).spk);
        saveTrustedDevice({
          id: meshDeviceId(fakeSpk),
          name: "temp-box",
          spk: fakeSpk,
          pk: preferredVaultPubKey(generateIdentity()),
          url: "",
          scope: "lan",
          pairedAt: new Date().toISOString(),
        });
        assert.equal(removeTrustedDeviceRecord("temp-box")?.name, "temp-box");
      });

      await rpc("close");
    } finally {
      hostProc.kill();
      rmSync(rootTmp, { recursive: true, force: true });
    }
  });
});

describe("trusted devices — CLI and background daemon templates", () => {
  test("hush devices --json outputs structured device status without crashing", () => {
    const home = mkdtempSync(join(tmpdir(), "hush-dev-cli-"));
    try {
      const id = generateIdentity();
      const r = spawnSync(process.execPath, [CLI, "devices", "--json"], {
        encoding: "utf8",
        env: {
          ...process.env,
          HOME: home,
          HUSH_HOME: home,
          HUSH_IDENTITY: encodeSecret(id),
          HUSH_NO_KEYCHAIN: "1",
          HUSH_BIOMETRY: "off",
          NO_COLOR: "1",
        },
      });
      assert.equal(r.status, 0, r.stderr);
      const parsed = JSON.parse(r.stdout) as { self: { name: string }; computers: unknown[]; passkeys: unknown[]; unlock: unknown };
      assert.equal(typeof parsed.self.name, "string");
      assert.deepEqual(parsed.computers, []);
      assert.deepEqual(parsed.passkeys, []);
      assert.equal(parsed.unlock, null);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("hush devices policy CLI toggles --remote-unlock and --notify-url", () => {
    const home = mkdtempSync(join(tmpdir(), "hush-dev-policy-cli-"));
    try {
      const id = generateIdentity();
      const env = {
        ...process.env,
        HOME: home,
        HUSH_HOME: home,
        HUSH_IDENTITY: encodeSecret(id),
        HUSH_NO_KEYCHAIN: "1",
        HUSH_BIOMETRY: "off",
        NO_COLOR: "1",
      };
      const run = (...args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env });
      assert.equal(run("devices", "policy", "--remote-unlock", "on", "--notify-url", "https://ntfy.sh/test-cli").status, 0);
      const show = run("devices", "policy");
      assert.equal(show.status, 0);
      assert.match(show.stdout, /requireRemoteUnlock:\s*on/);
      assert.match(show.stdout, /https:\/\/ntfy\.sh\/test-cli/);
      assert.equal(run("devices", "policy", "--remote-unlock", "off", "--notify-url", "off").status, 0);
      const showOff = run("devices", "policy");
      assert.match(showOff.stdout, /requireRemoteUnlock:\s*off/);

      assert.equal(
        run("devices", "policy", "--tailnet-only", "on", "--tunnel", "https://hush-demo.trycloudflare.com/extra").status,
        0,
      );
      const showNet = run("devices", "policy");
      assert.match(showNet.stdout, /tailnetOnly:\s*on/);
      assert.match(showNet.stdout, /https:\/\/hush-demo\.trycloudflare\.com/);
      assert.equal(run("devices", "policy", "--tailnet-only", "off", "--tunnel", "off").status, 0);
      const showReset = run("devices", "policy");
      assert.match(showReset.stdout, /tailnetOnly:\s*off/);
      assert.match(showReset.stdout, /tunnelUrl:\s*\(none\)/);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("installDevicesDaemon and uninstallDevicesDaemon render valid launchd and systemd files in dryRun", () => {
    const fakeHome = mkdtempSync(join(tmpdir(), "hush-dev-daemon-"));
    try {
      const mac = installDevicesDaemon(["--port", "8790"], { home: fakeHome, os: "darwin", dryRun: true });
      assert.equal(mac.manager, "launchd");
      assert.ok(mac.unitPath.endsWith(`${DEVICES_LAUNCHD_LABEL}.plist`));
      const plist = readFileSync(mac.unitPath, "utf8");
      assert.ok(plist.includes(DEVICES_LAUNCHD_LABEL));
      assert.ok(plist.includes("<string>devices</string>"));
      assert.ok(plist.includes("<string>serve</string>"));
      assert.equal(uninstallDevicesDaemon({ home: fakeHome, os: "darwin", dryRun: true }).removed, true);
      assert.equal(existsSync(mac.unitPath), false);

      const lin = installDevicesDaemon(["--port", "8790"], { home: fakeHome, os: "linux", dryRun: true });
      assert.equal(lin.manager, "systemd");
      assert.ok(lin.unitPath.endsWith(DEVICES_SYSTEMD_SERVICE));
      const unit = readFileSync(lin.unitPath, "utf8");
      assert.ok(unit.includes("hush trusted devices mesh"));
      assert.ok(unit.includes("devices"));
      assert.equal(uninstallDevicesDaemon({ home: fakeHome, os: "linux", dryRun: true }).removed, true);
    } finally {
      rmSync(fakeHome, { recursive: true, force: true });
    }
  });

  test("resolveHushInvocation handles extensionless global npm bin symlinks and standalone binaries", () => {
    const tmp = mkdtempSync(join(tmpdir(), "hush-resolve-inv-"));
    try {
      const targetScript = join(tmp, "hush.js");
      const binLink = join(tmp, "hush");
      const fakeStandalone = join(tmp, "hush-bin");
      writeFileSync(targetScript, "#!/usr/bin/env node\n");
      writeFileSync(fakeStandalone, "binary");
      symlinkSync(targetScript, binLink);

      // Extensionless global npm symlink (`/opt/homebrew/bin/hush -> .../bin/hush.js`):
      const npmInv = resolveHushInvocation(["devices", "serve"], { execPath: process.execPath, argv1: binLink });
      assert.equal(npmInv.program, process.execPath);
      assert.deepEqual(npmInv.args, [realpathSync(targetScript), "devices", "serve"]);

      // Standalone compiled Bun binary (`/$bunfs/`):
      const bunInv = resolveHushInvocation(["devices", "serve"], { execPath: fakeStandalone, argv1: "/$bunfs/root/hush" });
      assert.equal(bunInv.program, fakeStandalone);
      assert.deepEqual(bunInv.args, ["devices", "serve"]);

      // Standalone compiled binary where argv[1] equals execPath:
      const selfInv = resolveHushInvocation(["devices", "serve"], { execPath: fakeStandalone, argv1: fakeStandalone });
      assert.equal(selfInv.program, fakeStandalone);
      assert.deepEqual(selfInv.args, ["devices", "serve"]);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("DeviceMeshServer auto-skips occupied ports and persists preferredPort without --port", async () => {
    const home = mkdtempSync(join(tmpdir(), "hush-dev-autoport-"));
    const id = generateIdentity();
    const blocker = createTcpServer();
    let mesh: DeviceMeshServer | null = null;
    try {
      await new Promise<void>((resolve) => blocker.listen(0, "127.0.0.1", () => resolve()));
      const busyPort = (blocker.address() as { port: number }).port;
      writeFileSync(join(home, "mesh-state.json"), JSON.stringify({ revoked: [], preferredPort: busyPort }) + "\n");

      await withMachineEnv({ home, identity: encodeSecret(id) }, async () => {
        mesh = new DeviceMeshServer({ host: "127.0.0.1", noTls: true });
        await mesh.listen();
        assert.notEqual(mesh.port, busyPort);
        assert.ok(mesh.port > 0);
        assert.equal(loadMeshState().preferredPort, mesh.port);
      });
    } finally {
      if (mesh) await withMachineEnv({ home, identity: encodeSecret(id) }, () => mesh!.close());
      await new Promise<void>((resolve) => blocker.close(() => resolve()));
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("local loopback control bridge lets CLI/UI share a running daemon and self-heal peer URLs via /mesh/announce", async () => {
    const rootTmp = mkdtempSync(join(tmpdir(), "hush-dev-ctrl-"));
    const homeA = join(rootTmp, "home-a");
    const homeB = join(rootTmp, "home-b");
    mkdirSync(homeA, { recursive: true });
    mkdirSync(homeB, { recursive: true });
    const idA = generateIdentity();
    const idB = generateIdentity();
    const envA = { home: homeA, identity: encodeSecret(idA) };
    const envB = { home: homeB, identity: encodeSecret(idB) };
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

    const hostScript = `
      import { createInterface } from "node:readline";
      import { DeviceMeshServer, loadTrustedDevices, syncWithDevices } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "devices.ts")).href)};
      const server = new DeviceMeshServer({
        host: "127.0.0.1",
        port: 0,
        noTls: true,
        name: "mac-a",
        enableControl: true,
        onApproveJoin: async () => true,
      });
      await server.listen();
      process.stdout.write(JSON.stringify({ ready: true, url: server.url }) + "\\n");
      const rl = createInterface({ input: process.stdin });
      for await (const line of rl) {
        if (!line.trim()) continue;
        const msg = JSON.parse(line);
        if (msg.cmd === "peers") {
          process.stdout.write(JSON.stringify({ peers: loadTrustedDevices() }) + "\\n");
        } else if (msg.cmd === "sync") {
          process.stdout.write(JSON.stringify({ sync: await syncWithDevices() }) + "\\n");
        } else if (msg.cmd === "close") {
          await server.close();
          process.stdout.write(JSON.stringify({ closed: true }) + "\\n");
          break;
        }
      }
    `;

    const child = spawn(process.execPath, ["--input-type=module", "-e", hostScript], {
      env: {
        ...process.env,
        HUSH_HOME: homeA,
        HUSH_IDENTITY: encodeSecret(idA),
        HUSH_NO_KEYCHAIN: "1",
        HUSH_BIOMETRY: "off",
        HUSH_NO_DIALOG: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const lines: string[] = [];
    let waiter: ((line: string) => void) | null = null;
    let buf = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (waiter) {
          const fn = waiter;
          waiter = null;
          fn(line);
        } else {
          lines.push(line);
        }
      }
    });
    const nextJson = <T>(): Promise<T> =>
      new Promise<T>((resolve) => {
        if (lines.length) resolve(JSON.parse(lines.shift()!) as T);
        else waiter = (l) => resolve(JSON.parse(l) as T);
      });
    const rpc = async <T>(cmd: string): Promise<T> => {
      child.stdin.write(JSON.stringify({ cmd }) + "\n");
      return nextJson<T>();
    };

    let serverB: DeviceMeshServer | null = null;
    try {
      const ready = await nextJson<{ ready: boolean; url: string }>();
      assert.equal(ready.ready, true);

      let pairingCode = "";
      await withMachineEnv(envA, async () => {
        // Cross-process probe & pairing over loopback control bridge (exact CLI/UI path!)
        const status = await probeLocalMeshControl();
        assert.ok(status);
        assert.equal(status!.meshUrl, ready.url);
        assert.equal(status!.pairing, null);

        const session = await requestLocalControlPairing(120_000);
        assert.ok(session?.active);
        pairingCode = session!.computerCode;

        const view = await devicesOverview();
        assert.equal(view.self.serving, true);
        assert.equal(view.self.meshUrl, ready.url);
        assert.equal(view.pairing?.computerCode, pairingCode);
      });

      // Machine B joins BEFORE starting its own server (so A initially has url === "" for B!)
      await withMachineEnv(envB, async () => {
        const joined = await joinDeviceMesh(pairingCode, { name: "mac-b" });
        assert.equal(joined.hostName, "mac-a");
      });

      const before = await rpc<{ peers: { name: string; url: string }[] }>("peers");
      assert.equal(before.peers.length, 1);
      assert.equal(before.peers[0].url, "");

      // Machine B starts its own server and announces its live URL -> Machine A self-heals B's URL!
      await withMachineEnv(envB, async () => {
        serverB = new DeviceMeshServer({
          host: "127.0.0.1",
          port: 0,
          noTls: true,
          name: "mac-b",
        });
        await serverB.listen();
        const ann = await serverB.announceToPeers();
        assert.deepEqual(ann.announced, ["mac-a"]);
      });

      const after = await rpc<{ peers: { name: string; url: string }[] }>("peers");
      assert.equal(after.peers[0].url, serverB!.url);

      // Machine A can now sync directly back to Machine B!
      const synced = await withMachineEnv(envB, () => rpc<{ sync: { synced: string[]; errors: unknown[] } }>("sync"));
      assert.deepEqual(synced.sync.synced, ["mac-b"]);
      assert.equal(synced.sync.errors.length, 0);

      await withMachineEnv(envA, async () => {
        assert.equal(await stopLocalControlPairing(), true);
      });

      await rpc("close");
    } finally {
      if (serverB) await withMachineEnv(envB, () => serverB!.close());
      child.kill();
      rmSync(rootTmp, { recursive: true, force: true });
    }
  });

  test("multi-transport URL validation and smart LAN-first / Tailnet-first failover ordering", () => {
    // Private overlay & Twingate / ZeroTier / mDNS suffixes pass assertPrivatePeerUrl:
    assert.equal(assertPrivatePeerUrl("http://10.147.20.5:8790").scope, "lan");
    assert.equal(assertPrivatePeerUrl("http://devbox.twingate:8790").scope, "lan");
    assert.equal(assertPrivatePeerUrl("http://mac-mini.local:8790").scope, "lan");
    assert.equal(assertPrivatePeerUrl("http://node1.zt:8790").scope, "lan");
    assert.equal(assertPrivatePeerUrl("https://box.internal:8790").scope, "lan");
    // Cloud metadata is ALWAYS blocked even with .internal suffix or allowTunnel:
    assert.throws(() => assertPrivatePeerUrl("http://metadata.google.internal/computeMetadata"), /metadata/i);
    assert.throws(() => assertPeerUrl("https://metadata.google.internal", { allowTunnel: true }), /invalid tunnel/i);

    // Custom HTTPS tunnels require explicit opt-in and HTTPS only:
    assert.deepEqual(assertPeerUrl("https://hush.mybox.dev/path", { allowTunnel: true }), {
      url: "https://hush.mybox.dev",
      scope: "tunnel",
    });
    assert.throws(() => assertPeerUrl("http://hush.mybox.dev", { allowTunnel: true }), /https:\/\//i);

    const mixed = [
      "https://hush.mybox.dev",
      "http://10.147.20.5:8792",
      "https://mac.tail0f78a.ts.net:8791",
      "http://192.168.1.42:8792",
    ];
    // Both have Tailscale -> Tailnet first, then LAN, then ZeroTier overlay, then HTTPS tunnel:
    assert.deepEqual(orderedPeerUrls(mixed, { tailnetIp: "100.80.1.2" }), [
      "https://mac.tail0f78a.ts.net:8791",
      "http://192.168.1.42:8792",
      "http://10.147.20.5:8792",
      "https://hush.mybox.dev",
    ]);
    // Tailscale switched OFF locally -> LAN is first line of attach, then overlay, then tunnel, then Tailnet:
    assert.deepEqual(orderedPeerUrls(mixed, { tailnetIp: null, tailnetDns: null }), [
      "http://192.168.1.42:8792",
      "http://10.147.20.5:8792",
      "https://hush.mybox.dev",
      "https://mac.tail0f78a.ts.net:8791",
    ]);
    assert.ok(Array.isArray(detectAllPrivateIPv4s()));
  });

  test("joinDeviceMesh and syncWithDevices automatically fail over from dead Tailnet endpoint to live LAN fallback", async () => {
    const rootTmp = mkdtempSync(join(tmpdir(), "hush-dev-failover-"));
    const homeA = join(rootTmp, "home-a");
    const homeB = join(rootTmp, "home-b");
    mkdirSync(homeA, { recursive: true });
    mkdirSync(homeB, { recursive: true });
    const idA = generateIdentity();
    const idB = generateIdentity();
    const envB = { home: homeB, identity: encodeSecret(idB) };
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

    const hostScript = `
      import { createInterface } from "node:readline";
      import { DeviceMeshServer, encodePairingCode, meshSigner, meshTransportKey } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "devices.ts")).href)};
      import { encodeSpk, encodePub } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "crypto.ts")).href)};
      import { requireIdentity } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "identity.ts")).href)};
      const server = new DeviceMeshServer({
        host: "127.0.0.1",
        port: 0,
        noTls: true,
        name: "mac-failover",
        onApproveJoin: async () => true,
      });
      await server.listen();
      const s = server.startPairing({ ttlMs: 120_000 });
      const id = requireIdentity();
      // Craft pairing code with an unreachable primary Tailnet URL + live LAN fallback URL!
      const code = encodePairingCode({
        u: "http://127.0.0.1:1",
        us: [server.url],
        s: s.secret,
        k: encodeSpk(meshSigner(id).spk),
        x: encodePub(meshTransportKey(id).pub),
        n: "mac-failover",
        sc: "auto",
      });
      process.stdout.write(JSON.stringify({ ready: true, code, liveUrl: server.url }) + "\\n");
      const rl = createInterface({ input: process.stdin });
      for await (const line of rl) {
        if (line.trim() === "close") {
          await server.close();
          break;
        }
      }
    `;

    const child = spawn(process.execPath, ["--input-type=module", "-e", hostScript], {
      env: {
        ...process.env,
        HUSH_HOME: homeA,
        HUSH_IDENTITY: encodeSecret(idA),
        HUSH_NO_KEYCHAIN: "1",
        HUSH_BIOMETRY: "off",
        HUSH_NO_DIALOG: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const readyLine = await new Promise<string>((resolve) => {
      let buf = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (c: string) => {
        buf += c;
        const i = buf.indexOf("\n");
        if (i !== -1) resolve(buf.slice(0, i));
      });
    });
    const ready = JSON.parse(readyLine) as { ready: boolean; code: string; liveUrl: string };
    try {
      await withMachineEnv(envB, async () => {
        const joined = await joinDeviceMesh(ready.code, { name: "mac-lan" });
        assert.equal(joined.hostName, "mac-failover");
        assert.equal(joined.hostUrl, ready.liveUrl);
        assert.ok(joined.device.urls?.includes(ready.liveUrl));

        // Corrupt primary URL back to dead port 1 while keeping fallback in `urls` -> syncWithDevices must auto-failover!
        saveTrustedDevice({ ...joined.device, url: "http://127.0.0.1:1", urls: ["http://127.0.0.1:1", ready.liveUrl] });
        const synced = await syncWithDevices({ timeoutMs: 2500 });
        assert.deepEqual(synced.synced, ["mac-failover"]);
        assert.equal(synced.errors.length, 0);
      });
      child.stdin.write("close\n");
    } finally {
      child.kill();
      rmSync(rootTmp, { recursive: true, force: true });
    }
  });

  test("decodePairingCode accepts pasted full `hush devices join hushdev1:...` commands", () => {
    const id = generateIdentity();
    const signer = meshSigner(id);
    const spk = encodeSpk(signer.spk);
    const code = encodePairingCode({
      u: "http://192.168.1.10:8790",
      s: "b".repeat(43),
      k: spk,
      n: "MacBook",
      sc: "auto",
    });
    assert.equal(decodePairingCode(`  hush devices join ${code}  `).k, spk);
    assert.equal(decodePairingCode(`"${code}"`).k, spk);
  });

  test("live peer sync parity detects synced vs out-of-sync and auto-rediscovers moved ports on pinned hosts", async () => {
    const rootTmp = mkdtempSync(join(tmpdir(), "hush-dev-parity-"));
    const homeA = join(rootTmp, "home-a");
    const homeB = join(rootTmp, "home-b");
    mkdirSync(homeA, { recursive: true });
    mkdirSync(homeB, { recursive: true });
    const idA = generateIdentity();
    const idB = generateIdentity();
    const envB = { home: homeB, identity: encodeSecret(idB) };
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

    const hostScript = `
      import { createInterface } from "node:readline";
      import { mkdirSync } from "node:fs";
      import { dirname } from "node:path";
      import { DeviceMeshServer } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "devices.ts")).href)};
      import { globalVaultPath } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "library.ts")).href)};
      import { requireIdentity } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "identity.ts")).href)};
      import { Vault } from ${JSON.stringify(pathToFileURL(join(repoRoot, "src", "vault.ts")).href)};

      const id = requireIdentity();
      const gPath = globalVaultPath();
      mkdirSync(dirname(gPath), { recursive: true });
      const v = Vault.create(gPath, "global", { name: "mac-a", pub: id.pub, priv: id.priv });
      v.set(id, "stripe", "STRIPE_KEY", "sk_test_parity");
      v.save();

      // Let DeviceMeshServer pick a free port automatically in 8790..8805!
      const server = new DeviceMeshServer({
        host: "127.0.0.1",
        noTls: true,
        name: "mac-a",
        onApproveJoin: async () => true,
      });
      await server.listen();
      const session = server.startPairing({ ttlMs: 120_000 });
      process.stdout.write(JSON.stringify({ ready: true, code: session.computerCode, url: server.url, port: server.port }) + "\\n");

      const rl = createInterface({ input: process.stdin });
      for await (const line of rl) {
        if (line.trim() === "close") {
          await server.close();
          break;
        }
      }
    `;

    const child = spawn(process.execPath, ["--input-type=module", "-e", hostScript], {
      env: {
        ...process.env,
        HUSH_HOME: homeA,
        HUSH_IDENTITY: encodeSecret(idA),
        HUSH_NO_KEYCHAIN: "1",
        HUSH_BIOMETRY: "off",
        HUSH_NO_DIALOG: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const readyLine = await new Promise<string>((resolve) => {
      let buf = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (c: string) => {
        buf += c;
        const i = buf.indexOf("\n");
        if (i !== -1) resolve(buf.slice(0, i));
      });
    });
    const ready = JSON.parse(readyLine) as { ready: boolean; code: string; url: string; port: number };
    try {
      await withMachineEnv(envB, async () => {
        const joined = await joinDeviceMesh(ready.code, { name: "mac-b" });
        assert.equal(joined.hostName, "mac-a");

        // 1. Immediately after join: devicesOverview reports live state = "synced"!
        const v1 = await devicesOverview();
        assert.equal(v1.computers[0].live?.state, "synced");
        assert.equal(v1.computers[0].live?.remoteKeyCount, 1);
        assert.equal(v1.self.vault.keyCount, 1);

        // 2. Second sync with no changes reports status = "up-to-date"!
        const sy1 = await syncWithDevices();
        assert.equal(sy1.details[0]?.status, "up-to-date");

        // 3. Edit local global vault on Machine B -> devicesOverview immediately reports "out-of-sync" + guidance!
        const gv = openGlobal()!;
        gv.set(idB, "openai", "OPENAI_API_KEY", "sk-new-on-b");
        gv.save();
        const v2 = await devicesOverview();
        assert.equal(v2.computers[0].live?.state, "out-of-sync");
        assert.ok(v2.guidance.some((g) => /sync/i.test(g)));

        // 4. Corrupt peer port to a wrong stale port (simulating peer moving ports on reboot) ->
        //    syncWithDevices must auto-rediscover the real port in 8790..8805, verify spk, and sync cleanly!
        const wrongPort = ready.port === 8799 ? 8798 : 8799;
        saveTrustedDevice({ ...joined.device, url: `http://127.0.0.1:${wrongPort}`, urls: [`http://127.0.0.1:${wrongPort}`] });
        const sy2 = await syncWithDevices({ timeoutMs: 2500 });
        assert.deepEqual(sy2.synced, ["mac-a"]);
        assert.equal(sy2.errors.length, 0);
        assert.equal(sy2.details[0]?.status, "synced");
        assert.equal(sy2.details[0]?.totalKeys, 2);

        // 5. After rediscovery + sync: devicesOverview is back to "synced" with 2 keys!
        const v3 = await devicesOverview();
        assert.equal(v3.computers[0].live?.state, "synced");
        assert.equal(v3.computers[0].live?.remoteKeyCount, 2);
        assert.equal(v3.computers[0].url, ready.url);
      });
      child.stdin.write("close\n");
    } finally {
      child.kill();
      rmSync(rootTmp, { recursive: true, force: true });
    }
  });
});
