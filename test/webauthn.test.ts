/**
 * Phase 5 tests:
 *  - Zero-dep WebAuthn CBOR/COSE/P-256 ES256 registration & assertion verification
 *  - End-to-end Phone/Cross-Mac Passkey Approval Hub (SSE + local IPC + broker mount)
 *  - #11 background daemon plist & systemd unit generation/installation
 *  - #12 light-terminal QR inversion
 */
import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  approvalChallenge,
  decodeCbor,
  loadWebAuthnDevices,
  removeWebAuthnDevice,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "../src/webauthn.ts";
import {
  checkNotifyUrl,
  createWebAuthnServer,
  requestWebAuthnApproval,
  setActiveWebAuthnHub,
  startLocalWebAuthnBridge,
  WebAuthnHub,
} from "../src/approvals-web.ts";
import { clearApprovalCache, requestApproval } from "../src/approval.ts";
import { createBroker } from "../src/broker.ts";
import { generateIdentity } from "../src/crypto.ts";
import { DEFAULT_POLICY } from "../src/mcp.ts";
import { Vault } from "../src/vault.ts";
import { installApprovalsDaemon, renderLaunchdPlist, renderSystemdUnit, uninstallApprovalsDaemon } from "../src/daemon.ts";
import { qrShouldInvert, qrToTerminal } from "../src/qr.ts";

// ------------------------------------------------------------------ Minimal CBOR encoder for test fixtures

function cborHead(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n >>> 0, 1);
  return b;
}

function encodeCbor(v: unknown): Buffer {
  if (typeof v === "number") {
    return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
  }
  if (v instanceof Uint8Array) {
    return Buffer.concat([cborHead(2, v.length), Buffer.from(v)]);
  }
  if (typeof v === "string") {
    const b = Buffer.from(v, "utf8");
    return Buffer.concat([cborHead(3, b.length), b]);
  }
  if (Array.isArray(v)) {
    return Buffer.concat([cborHead(4, v.length), ...v.map(encodeCbor)]);
  }
  if (v instanceof Map) {
    const parts: Buffer[] = [cborHead(5, v.size)];
    for (const [k, val] of v.entries()) {
      parts.push(encodeCbor(k), encodeCbor(val));
    }
    return Buffer.concat(parts);
  }
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  throw new Error(`unsupported test CBOR value: ${typeof v}`);
}

/** Build a synthetic hardware P-256 authenticator (iPhone Face ID / Android Fingerprint / Mac Touch ID). */
function makeSyntheticAuthenticator(rpId: string, origin: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  const credId = randomBytes(32);
  const rpIdHash = createHash("sha256").update(rpId).digest();

  const cose = new Map<unknown, unknown>([
    [1, 2], // kty: EC2
    [3, -7], // alg: ES256
    [-1, 1], // crv: P-256
    [-2, x],
    [-3, y],
  ]);
  const coseBuf = encodeCbor(cose);

  return {
    credentialId: credId.toString("base64url"),
    register(challenge: string, opts: { flags?: number; signCount?: number; origin?: string; rpId?: string; crossOrigin?: boolean } = {}) {
      const hash = opts.rpId ? createHash("sha256").update(opts.rpId).digest() : rpIdHash;
      const flags = opts.flags ?? (0x01 | 0x04 | 0x40); // UP | UV | AT
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(opts.signCount ?? 0, 0);
      const aaguid = Buffer.alloc(16, 0xab);
      const lenBuf = Buffer.alloc(2);
      lenBuf.writeUInt16BE(credId.length, 0);
      const authData = Buffer.concat([hash, Buffer.from([flags]), sc, aaguid, lenBuf, credId, coseBuf]);
      const attObj = encodeCbor(
        new Map<unknown, unknown>([
          ["fmt", "none"],
          ["attStmt", new Map()],
          ["authData", authData],
        ]),
      );
      const clientData = Buffer.from(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin: opts.origin ?? origin,
          crossOrigin: opts.crossOrigin ?? false,
        }),
      );
      return {
        clientDataJSON: clientData.toString("base64url"),
        attestationObject: attObj.toString("base64url"),
      };
    },
    assert(challenge: string, opts: { flags?: number; signCount?: number; origin?: string; rpId?: string; crossOrigin?: boolean } = {}) {
      const hash = opts.rpId ? createHash("sha256").update(opts.rpId).digest() : rpIdHash;
      const flags = opts.flags ?? (0x01 | 0x04); // UP | UV
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(opts.signCount ?? 0, 0);
      const authData = Buffer.concat([hash, Buffer.from([flags]), sc]);
      const clientData = Buffer.from(
        JSON.stringify({
          type: "webauthn.get",
          challenge,
          origin: opts.origin ?? origin,
          crossOrigin: opts.crossOrigin ?? false,
        }),
      );
      const clientHash = createHash("sha256").update(clientData).digest();
      const sig = cryptoSign("sha256", Buffer.concat([authData, clientHash]), privateKey);
      return {
        credentialId: credId.toString("base64url"),
        clientDataJSON: clientData.toString("base64url"),
        authenticatorData: authData.toString("base64url"),
        signature: sig.toString("base64url"),
      };
    },
  };
}

let tmp: string;
let savedHome: string | undefined;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "hush-webauthn-"));
  savedHome = process.env.HUSH_HOME;
  process.env.HUSH_HOME = join(tmp, "hush-home");
  clearApprovalCache();
  setActiveWebAuthnHub(null);
});

afterEach(() => {
  setActiveWebAuthnHub(null);
  clearApprovalCache();
  if (savedHome === undefined) delete process.env.HUSH_HOME;
  else process.env.HUSH_HOME = savedHome;
  rmSync(tmp, { recursive: true, force: true });
});

describe("WebAuthn CBOR & ES256 verification", () => {
  test("CBOR decoder round-trips nested types and rejects trailing bytes", () => {
    const encoded = encodeCbor(new Map<unknown, unknown>([["a", 1], [-2, Buffer.from([1, 2, 3])], ["list", [true, false, null, "hi"]]]));
    const decoded = decodeCbor(encoded) as Map<unknown, unknown>;
    assert.equal(decoded.get("a"), 1);
    assert.deepEqual(Buffer.from(decoded.get(-2) as Uint8Array), Buffer.from([1, 2, 3]));
    assert.deepEqual(decoded.get("list"), [true, false, null, "hi"]);
    assert.throws(() => decodeCbor(Buffer.concat([encoded, Buffer.from([0x00])])), /trailing/);
  });

  test("verifies registration & assertion and enforces UV, origin, rpId, challenge, and signCount", () => {
    const rpId = "mac.tailnet.ts.net";
    const origin = "https://mac.tailnet.ts.net:8789";
    const auth = makeSyntheticAuthenticator(rpId, origin);
    const regCh = randomBytes(32).toString("base64url");

    // UV=0 refused at registration
    const noUvReg = verifyWebAuthnRegistration({
      ...auth.register(regCh, { flags: 0x01 | 0x40 }),
      expectedChallenge: regCh,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(noUvReg.ok, false);
    assert.match(noUvReg.reason, /UV/);

    // Wrong origin refused
    const badOriginReg = verifyWebAuthnRegistration({
      ...auth.register(regCh, { origin: "https://evil.example" }),
      expectedChallenge: regCh,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(badOriginReg.ok, false);

    // Valid registration succeeds
    const reg = verifyWebAuthnRegistration({
      ...auth.register(regCh, { signCount: 1 }),
      expectedChallenge: regCh,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(reg.ok, true);
    if (!reg.ok) return;

    const chOnce = approvalChallenge({
      id: "req1",
      action: "run",
      summary: "Run: deploy",
      detail: ["Injects: STRIPE_KEY"],
      code: "4821",
      decision: "once",
      nonce: "n1",
      expires: Date.now() + 60_000,
    });
    const chSess = approvalChallenge({
      id: "req1",
      action: "run",
      summary: "Run: deploy",
      detail: ["Injects: STRIPE_KEY"],
      code: "4821",
      decision: "session",
      nonce: "n1",
      expires: Date.now() + 60_000,
    });
    assert.notEqual(chOnce, chSess);

    // Valid assertion with advancing signCount succeeds
    const ok = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { signCount: 2 }),
      expectedChallenge: chOnce,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: reg.signCount },
    });
    assert.equal(ok.ok, true);

    // UV=0 refused even with valid signature!
    const noUv = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { flags: 0x01, signCount: 3 }),
      expectedChallenge: chOnce,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: 2 },
    });
    assert.equal(noUv.ok, false);
    assert.match(noUv.reason, /UV/);

    // Trying to upgrade a "once" signature into "session" fails challenge check
    const upgraded = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { signCount: 3 }),
      expectedChallenge: chSess,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: 2 },
    });
    assert.equal(upgraded.ok, false);
    assert.match(upgraded.reason, /challenge/);

    // Replayed / regressed signCount refused
    const replay = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { signCount: 2 }),
      expectedChallenge: chOnce,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: 2 },
    });
    assert.equal(replay.ok, false);
    assert.match(replay.reason, /signCount/);

    // Synced passkeys reporting signCount=0 -> 0 remain valid per W3C WebAuthn §7.2
    const synced = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { signCount: 0 }),
      expectedChallenge: chOnce,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: 0 },
    });
    assert.equal(synced.ok, true);

    // Wrong rpIdHash refused
    const badRp = verifyWebAuthnAssertion({
      ...auth.assert(chOnce, { rpId: "other.ts.net", signCount: 3 }),
      expectedChallenge: chOnce,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credential: { publicKey: reg.publicKey, signCount: 2 },
    });
    assert.equal(badRp.ok, false);
    assert.match(badRp.reason, /rpIdHash/);
  });
});

describe("WebAuthnHub, local IPC bridge & broker mount", () => {
  test("end-to-end phone pairing, SSE delivery, UV=1 biometric approval & replay refusal", async () => {
    const port = 0;
    const tmpSrv = createWebAuthnServer(new WebAuthnHub({ rpId: "localhost", origin: "http://localhost:1" }));
    await new Promise<void>((r) => tmpSrv.listen(port, "127.0.0.1", () => r()));
    const boundPort = (tmpSrv.address() as { port: number }).port;
    await new Promise<void>((r) => tmpSrv.close(() => r()));

    const origin = `http://localhost:${boundPort}`;
    const hub = new WebAuthnHub({ rpId: "localhost", origin });
    const server = createWebAuthnServer(hub);
    await new Promise<void>((r) => server.listen(boundPort, "127.0.0.1", () => r()));
    const bridge = await startLocalWebAuthnBridge(hub);

    try {
      // 1. Pair a synthetic iPhone
      const pairing = hub.createPairing({ defaultName: "Omar iPhone" });
      const infoRes = await fetch(`${origin}/approve/pair-info`, {
        method: "POST",
        headers: { "content-type": "application/json", origin },
        body: JSON.stringify({ token: pairing.token }),
      });
      assert.equal(infoRes.status, 200);
      const pairInfo = (await infoRes.json()) as { challenge: string; rpId: string };
      assert.equal(pairInfo.rpId, "localhost");

      const iphone = makeSyntheticAuthenticator("localhost", origin);
      const regPayload = iphone.register(pairInfo.challenge, { signCount: 1 });
      const regRes = await fetch(`${origin}/approve/register`, {
        method: "POST",
        headers: { "content-type": "application/json", origin },
        body: JSON.stringify({ token: pairing.token, name: "Omar iPhone", ...regPayload }),
      });
      assert.equal(regRes.status, 200);
      const registered = (await regRes.json()) as { credentialId: string; deviceToken: string; deviceName: string };
      assert.equal(registered.deviceName, "Omar iPhone");
      assert.equal(loadWebAuthnDevices().length, 1);

      // Single-use pairing token cannot be reused
      const reuseRes = await fetch(`${origin}/approve/register`, {
        method: "POST",
        headers: { "content-type": "application/json", origin },
        body: JSON.stringify({ token: pairing.token, name: "Attacker", ...regPayload }),
      });
      assert.equal(reuseRes.status, 404);

      // Unauthenticated SSE refused
      const unauthSse = await fetch(`${origin}/approve/events`);
      assert.equal(unauthSse.status, 401);

      // 2. Connect SSE with bearer token
      const sseAbort = new AbortController();
      const sseRes = await fetch(`${origin}/approve/events`, {
        headers: { authorization: `Bearer ${registered.deviceToken}` },
        signal: sseAbort.signal,
      });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body!.getReader();
      const dec = new TextDecoder();

      // Trigger approval via local IPC bridge (just like a separate `hush run` process would!)
      // NOTE: activeHub is NOT set, proving the Unix-socket / loopback IPC bridge works cross-process.
      const approvalPromise = requestApproval(
        join(tmp, "vault-dir"),
        {
          action: "run",
          summary: "Run: deploy prod",
          detail: ["Injects: STRIPE_KEY"],
          scope: "run:prod",
          ttlSeconds: 900,
          biometry: "required",
          sessionGrant: false,
          timeoutMs: 10_000,
        },
        { authenticate: async () => "unavailable", resolveDialogProgram: () => null },
      );

      // Read SSE until we see the `approval` event
      let sseBuf = "";
      let pendingReq: { id: string; code: string; challenges: { once: string } } | null = null;
      while (!pendingReq) {
        const { value, done } = await reader.read();
        assert.equal(done, false);
        sseBuf += dec.decode(value, { stream: true });
        for (const block of sseBuf.split("\n\n")) {
          if (block.includes("event: approval")) {
            const dataLine = block.split("\n").find((l) => l.startsWith("data:"));
            if (dataLine) pendingReq = JSON.parse(dataLine.slice(5).trim());
          }
        }
      }
      assert.ok(pendingReq);

      // First try UV=0 -> must be 403 and keep request alive!
      const badSig = iphone.assert(pendingReq.challenges.once, { flags: 0x01, signCount: 2 });
      const badResp = await fetch(`${origin}/approve/respond`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin,
          authorization: `Bearer ${registered.deviceToken}`,
        },
        body: JSON.stringify({ id: pendingReq.id, decision: "once", ...badSig }),
      });
      assert.equal(badResp.status, 403);

      // Now send real UV=1 Face ID assertion -> succeeds!
      const goodSig = iphone.assert(pendingReq.challenges.once, { flags: 0x01 | 0x04, signCount: 2 });
      const goodResp = await fetch(`${origin}/approve/respond`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin,
          authorization: `Bearer ${registered.deviceToken}`,
        },
        body: JSON.stringify({ id: pendingReq.id, decision: "once", ...goodSig }),
      });
      assert.equal(goodResp.status, 200);

      // Replay attempt gets 404
      const replayResp = await fetch(`${origin}/approve/respond`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin,
          authorization: `Bearer ${registered.deviceToken}`,
        },
        body: JSON.stringify({ id: pendingReq.id, decision: "once", ...goodSig }),
      });
      assert.equal(replayResp.status, 404);

      const outcome = await approvalPromise;
      assert.equal(outcome.decision, "once");
      assert.equal(outcome.via, "biometry");
      assert.match(outcome.note ?? "", /Omar iPhone/);

      // Removing device stops future approvals
      assert.ok(removeWebAuthnDevice("Omar iPhone"));
      assert.equal(await requestWebAuthnApproval({ action: "run", summary: "x", detail: [], code: "1234", ttlSeconds: null }, 1000), null);

      sseAbort.abort();
      await reader.cancel().catch(() => {});
    } finally {
      hub.close();
      await bridge.close();
      server.closeAllConnections?.();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  test("broker mounts /approve for allowed tailnet peer while keeping Origin blocked on /mcp", async () => {
    const id = generateIdentity();
    const vaultPath = join(tmp, ".hush", "vault.json");
    const vault = Vault.create(vaultPath, "broker-test", { name: "owner", pub: id.pub, priv: id.priv });
    const hub = new WebAuthnHub({ rpId: "broker.ts.net", origin: "https://broker.ts.net:8788" });
    const server = createBroker({
      base: { vault, hushDir: join(tmp, ".hush"), policy: { ...DEFAULT_POLICY }, identity: { ...id, source: "test" }, root: tmp, defaultEnv: "default" },
      sets: ["default"],
      allow: ["alice@example.com"],
      whois: async () => ({ login: "alice@example.com", node: "iphone.ts.net", tags: [], caps: {} }),
      webAuthn: hub,
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as { port: number }).port;
    try {
      const pwa = await fetch(`http://127.0.0.1:${port}/approve`);
      assert.equal(pwa.status, 200);
      assert.match(await pwa.text(), /Biometric Approvals/);

      // /mcp STILL refuses browser Origin header (DNS rebinding guard untouched!)
      const mcp = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: "{}",
      });
      assert.equal(mcp.status, 403);
    } finally {
      hub.close();
      server.closeAllConnections?.();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  test("checkNotifyUrl enforces https except localhost and forbids embedded creds", () => {
    assert.equal(checkNotifyUrl("https://ntfy.sh/hush-test"), "https://ntfy.sh/hush-test");
    assert.equal(checkNotifyUrl("http://127.0.0.1:9999/hook"), "http://127.0.0.1:9999/hook");
    assert.throws(() => checkNotifyUrl("http://ntfy.sh/hush-test"), /https/);
    assert.throws(() => checkNotifyUrl("https://user:pass@ntfy.sh/topic"), /credentials/);
  });
});

describe("Daemon installation (#11) & QR light-terminal invert (#12)", () => {
  test("renders safely escaped launchd plist and systemd unit", () => {
    const spec = {
      program: "/usr/local/bin/hush",
      args: ["approvals", "listen", "--web", "--notify-url", "https://ntfy.sh/a&b?x=1%20$foo"],
      logPath: "/Users/o'mar/Logs/hush.log",
      errPath: "/Users/o'mar/Logs/hush.err.log",
      envPath: "/usr/bin:/usr/local/bin",
    };
    const plist = renderLaunchdPlist(spec);
    assert.match(plist, /&amp;/);
    assert.match(plist, /&apos;/);
    assert.match(plist, /<key>RunAtLoad<\/key>/);

    const unit = renderSystemdUnit(spec);
    assert.match(unit, /%%20/);
    assert.match(unit, /\$\$foo/);
    assert.match(unit, /Restart=on-failure/);
  });

  test("installApprovalsDaemon / uninstallApprovalsDaemon dryRun writes & cleans up unit files", () => {
    const fakeHome = join(tmp, "home-mac");
    const mac = installApprovalsDaemon(["--web"], { home: fakeHome, os: "darwin", dryRun: true });
    assert.equal(mac.manager, "launchd");
    assert.equal(existsSync(mac.unitPath), true);
    assert.match(readFileSync(mac.unitPath, "utf8"), /--web/);
    assert.equal(uninstallApprovalsDaemon({ home: fakeHome, os: "darwin", dryRun: true }).removed, true);
    assert.equal(existsSync(mac.unitPath), false);

    const fakeLinux = join(tmp, "home-linux");
    const lin = installApprovalsDaemon(["--web"], { home: fakeLinux, os: "linux", dryRun: true });
    assert.equal(lin.manager, "systemd");
    assert.equal(existsSync(lin.unitPath), true);
    assert.match(readFileSync(lin.unitPath, "utf8"), /--web/);
    assert.equal(uninstallApprovalsDaemon({ home: fakeLinux, os: "linux", dryRun: true }).removed, true);
  });

  test("qrShouldInvert detects light COLORFGBG and qrToTerminal inverts cleanly", () => {
    assert.equal(qrShouldInvert({ COLORFGBG: "0;15" }), true);
    assert.equal(qrShouldInvert({ COLORFGBG: "0;7" }), true);
    assert.equal(qrShouldInvert({ COLORFGBG: "15;0" }), false);
    assert.equal(qrShouldInvert({ COLORFGBG: "15;8" }), false);
    assert.equal(qrShouldInvert({}), false);

    const normal = qrToTerminal("https://mac.ts.net/approve", "M", 2, false);
    const inverted = qrToTerminal("https://mac.ts.net/approve", "M", 2, true);
    assert.notEqual(normal, inverted);
    // Quiet zone top-left corner is foreground block on dark terminal, space on light terminal.
    assert.equal(normal[0], "█");
    assert.equal(inverted[0], " ");
  });
});

describe("Native Android Keystore P-256 protocol", () => {
  function makeNativePhone(rpId: string) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const raw65 = Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(jwk.x, "base64url"),
      Buffer.from(jwk.y, "base64url"),
    ]);
    return {
      publicKey: raw65.toString("base64url"),
      sign(domain: string, challenge: string): string {
        const msg = Buffer.from(`${domain}\n${rpId}\n${challenge}`, "utf8");
        return cryptoSign("sha256", msg, privateKey).toString("base64url");
      },
    };
  }

  test("pairs native Android device, approves over SSE with P-256 ECDSA, rejects wrong key/origin, unlocks & locks mesh", async () => {
    const rpId = "127.0.0.1";
    let unlockedBy: string | null = null;
    let lockedCount = 0;

    const hub = new WebAuthnHub({
      rpId,
      origin: "http://127.0.0.1:0",
      hostName: "mac-mini-test",
      getUrls: () => ["http://127.0.0.1:8791"],
      getMeshStatus: async () => ({
        vault: { keyCount: 42, setCount: 12 },
        unlock: unlockedBy ? { active: true, by: unlockedBy, via: "passkey", remainingMs: 600_000 } : null,
        computers: [{ name: "omarei-2", state: "synced", via: "lan", remoteKeyCount: 42 }],
      }),
      onNativeUnlock: async (deviceName, ttlSeconds) => {
        unlockedBy = deviceName;
        return { ok: true, expiresAt: Date.now() + ttlSeconds * 1000, remainingMs: ttlSeconds * 1000, notified: ["omarei-2"], unreachable: [] };
      },
      onNativeLock: async () => {
        unlockedBy = null;
        lockedCount++;
        return { locked: true, notified: ["omarei-2"] };
      },
    });
    const server = createWebAuthnServer(hub);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;
    (hub as unknown as { origin: string }).origin = base;
    setActiveWebAuthnHub(hub);

    try {
      const pairing = hub.createPairing({ defaultName: "Pixel 9" });
      const phone = makeNativePhone(rpId);
      const attacker = makeNativePhone(rpId);

      // 1. Fetch pair-info
      const infoRes = await fetch(`${base}/approve/pair-info`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: pairing.token }),
      });
      assert.equal(infoRes.status, 200);
      const info = (await infoRes.json()) as { challenge: string; rpId: string; hostName: string; urls: string[] };
      assert.equal(info.hostName, "mac-mini-test");
      assert.ok(info.urls.includes("http://127.0.0.1:8791"));

      // 2. Reject browser Origin header on native register
      const badOrigin = await fetch(`${base}/approve/register-native`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: base },
        body: JSON.stringify({
          token: pairing.token,
          name: "Pixel 9",
          publicKey: phone.publicKey,
          signature: phone.sign("hush/native-register/v1", info.challenge),
        }),
      });
      assert.equal(badOrigin.status, 403);

      // 3. Reject mismatched signature (attacker signing for phone's key)
      const badSig = await fetch(`${base}/approve/register-native`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token: pairing.token,
          name: "Pixel 9",
          publicKey: phone.publicKey,
          signature: attacker.sign("hush/native-register/v1", info.challenge),
        }),
      });
      assert.equal(badSig.status, 400);

      // 4. Valid hardware-key registration succeeds and burns the single-use token
      const regRes = await fetch(`${base}/approve/register-native`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token: pairing.token,
          name: "Pixel 9",
          platform: "android",
          publicKey: phone.publicKey,
          signature: phone.sign("hush/native-register/v1", info.challenge),
        }),
      });
      assert.equal(regRes.status, 200);
      const cred = (await regRes.json()) as { credentialId: string; deviceToken: string; deviceName: string; hostName: string };
      assert.equal(cred.deviceName, "Pixel 9");
      assert.equal(cred.hostName, "mac-mini-test");
      assert.equal(loadWebAuthnDevices()[0]?.kind, "native-android");

      // Reusing token fails
      const reuse = await fetch(`${base}/approve/register-native`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token: pairing.token,
          publicKey: phone.publicKey,
          signature: phone.sign("hush/native-register/v1", info.challenge),
        }),
      });
      assert.equal(reuse.status, 404);

      // 5. Connect SSE and receive live approval request
      const sseAc = new AbortController();
      const sseRes = await fetch(`${base}/approve/events`, {
        headers: { authorization: `Bearer ${cred.deviceToken}` },
        signal: sseAc.signal,
      });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body!.getReader();
      const dec = new TextDecoder();
      let buf = "";
      const nextEvent = async (): Promise<{ event: string; data: Record<string, unknown> }> => {
        while (true) {
          const idx = buf.indexOf("\n\n");
          if (idx >= 0) {
            const block = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            let ev = "message";
            let data = "";
            for (const line of block.split("\n")) {
              if (line.startsWith("event:")) ev = line.slice(6).trim();
              else if (line.startsWith("data:")) data += line.slice(5).trim();
            }
            if (data) return { event: ev, data: JSON.parse(data) };
          }
          const { value, done } = await reader.read();
          if (done) throw new Error("SSE ended unexpectedly");
          buf += dec.decode(value, { stream: true });
        }
      };

      const hello = await nextEvent();
      assert.equal(hello.event, "hello");
      assert.equal(hello.data.hostName, "mac-mini-test");

      // Fire approval request via requestApproval (no local biometry)
      const approvalPromise = requestApproval(
        join(tmp, "proj"),
        {
          action: "request",
          summary: "Request: POST https://fal.run/fal-ai/nano-banana",
          detail: ["Injects: FAL_KEY"],
          scope: "request:fal.run",
          ttlSeconds: 900,
          biometry: "required",
          sessionGrant: false,
        },
        { authenticate: async () => "unavailable", platform: () => "linux", resolveDialogProgram: () => null },
      );

      const ev = await nextEvent();
      assert.equal(ev.event, "approval");
      assert.equal(ev.data.hostName, "mac-mini-test");
      const reqId = ev.data.id as string;
      const challenges = ev.data.challenges as { once: string };

      // Wrong key signature is refused (403) and leaves request pending
      const forged = await fetch(`${base}/approve/respond`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${cred.deviceToken}` },
        body: JSON.stringify({
          id: reqId,
          decision: "once",
          credentialId: cred.credentialId,
          nativeSignature: attacker.sign("hush/native-approval/v1", challenges.once),
        }),
      });
      assert.equal(forged.status, 403);

      // Valid Android Keystore P-256 signature approves!
      const okRes = await fetch(`${base}/approve/respond`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${cred.deviceToken}` },
        body: JSON.stringify({
          id: reqId,
          decision: "once",
          credentialId: cred.credentialId,
          nativeSignature: phone.sign("hush/native-approval/v1", challenges.once),
        }),
      });
      assert.equal(okRes.status, 200);
      const outcome = await approvalPromise;
      assert.equal(outcome.decision, "once");
      assert.equal(outcome.via, "biometry");
      assert.match(outcome.note ?? "", /Android Fingerprint/);
      const firstResolved = await nextEvent();
      assert.equal(firstResolved.event, "resolved");
      assert.equal(firstResolved.data.id, reqId);

      // 6. Remote biometric unlock challenge -> signed unlock -> status -> lock
      const chRes = await fetch(`${base}/approve/unlock/challenge`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${cred.deviceToken}` },
        body: JSON.stringify({ ttlSeconds: 900 }),
      });
      assert.equal(chRes.status, 200);
      const ch = (await chRes.json()) as { challengeId: string; challenge: string; ttlSeconds: number };

      const unlockRes = await fetch(`${base}/approve/unlock`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${cred.deviceToken}` },
        body: JSON.stringify({
          challengeId: ch.challengeId,
          credentialId: cred.credentialId,
          nativeSignature: phone.sign("hush/native-unlock/v1", `${ch.challenge}\n${ch.ttlSeconds}`),
        }),
      });
      assert.equal(unlockRes.status, 200);
      assert.equal(unlockedBy, "Pixel 9");

      // Replaying the same unlock challenge fails (single-use)
      const replayUnlock = await fetch(`${base}/approve/unlock`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${cred.deviceToken}` },
        body: JSON.stringify({
          challengeId: ch.challengeId,
          credentialId: cred.credentialId,
          nativeSignature: phone.sign("hush/native-unlock/v1", `${ch.challenge}\n${ch.ttlSeconds}`),
        }),
      });
      assert.equal(replayUnlock.status, 404);

      const statusRes = await fetch(`${base}/approve/status`, {
        headers: { authorization: `Bearer ${cred.deviceToken}` },
      });
      assert.equal(statusRes.status, 200);
      const st = (await statusRes.json()) as { hostName: string; unlock: { by: string } | null; vault: { keyCount: number } };
      assert.equal(st.hostName, "mac-mini-test");
      assert.equal(st.unlock?.by, "Pixel 9");
      assert.equal(st.vault.keyCount, 42);

      const lockRes = await fetch(`${base}/approve/lock`, {
        method: "POST",
        headers: { authorization: `Bearer ${cred.deviceToken}` },
      });
      assert.equal(lockRes.status, 200);
      assert.equal(unlockedBy, null);
      assert.equal(lockedCount, 1);

      // 7. AbortSignal cancellation broadcasts `resolved` to phone SSE immediately
      const cancelAc = new AbortController();
      const pendingP = hub.request(
        { action: "run", summary: "Run: race-test", detail: [], code: "9999", ttlSeconds: null },
        30_000,
        cancelAc.signal,
      );
      const evRace = await nextEvent();
      assert.equal(evRace.event, "approval");
      cancelAc.abort();
      const evResolved = await nextEvent();
      assert.equal(evResolved.event, "resolved");
      assert.equal(evResolved.data.id, evRace.data.id);
      await pendingP;

      sseAc.abort();
    } finally {
      hub.close();
      server.closeAllConnections?.();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
