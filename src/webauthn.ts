/**
 * Zero-dependency WebAuthn (FIDO2 / Passkey) verification for phone and
 * cross-Mac biometric approvals.
 *
 * Why WebAuthn instead of a custom mobile app:
 *   - Every modern iPhone (Face ID / Touch ID), Android phone (Fingerprint /
 *     BiometricPrompt), Mac (Touch ID), Windows PC (Windows Hello), and YubiKey
 *     already has a hardware-backed WebAuthn authenticator built into the OS
 *     and browser.
 *   - No App Store install, no third-party push relay owning your keys, and
 *     zero runtime dependencies: verification uses only Node's `node:crypto`
 *     ECDSA-SHA256 (P-256 / ES256) and a tiny strict CBOR decoder for the
 *     authenticator's COSE public key and attestation object.
 *   - Every approval asserts `UP` (User Present) AND `UV` (User Verified —
 *     biometry or device PIN), binds to the exact `rpId` + `origin` + exact
 *     action/summary/detail/code/decision/single-use nonce, and enforces
 *     monotonic `signCount` when the authenticator maintains one.
 */
import { createHash, createPublicKey, timingSafeEqual, verify as cryptoVerify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { hushHome } from "./identity.ts";
import { parseJson } from "./json.ts";
import { restrictToOwner } from "./platform.ts";
import { writeFileAtomic } from "./vault-files.ts";

/** SPKI DER header for an uncompressed 65-byte NIST P-256 public key (0x04 || x || y). */
const P256_SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

const sha256 = (data: Uint8Array | string): Buffer => createHash("sha256").update(data).digest();

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

function equalStrings(a: string, b: string): boolean {
  return equalBytes(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

// ------------------------------------------------------------------ CBOR (RFC 8949)

interface CborCursor {
  buf: Uint8Array;
  pos: number;
  depth: number;
}

function readUint(c: CborCursor, ai: number): number {
  if (ai < 24) return ai;
  if (ai === 24) {
    if (c.pos + 1 > c.buf.length) throw new Error("truncated CBOR uint8");
    return c.buf[c.pos++];
  }
  if (ai === 25) {
    if (c.pos + 2 > c.buf.length) throw new Error("truncated CBOR uint16");
    const v = (c.buf[c.pos] << 8) | c.buf[c.pos + 1];
    c.pos += 2;
    return v;
  }
  if (ai === 26) {
    if (c.pos + 4 > c.buf.length) throw new Error("truncated CBOR uint32");
    const v =
      ((c.buf[c.pos] << 24) | (c.buf[c.pos + 1] << 16) | (c.buf[c.pos + 2] << 8) | c.buf[c.pos + 3]) >>> 0;
    c.pos += 4;
    return v;
  }
  if (ai === 27) {
    if (c.pos + 8 > c.buf.length) throw new Error("truncated CBOR uint64");
    const hi =
      ((c.buf[c.pos] << 24) | (c.buf[c.pos + 1] << 16) | (c.buf[c.pos + 2] << 8) | c.buf[c.pos + 3]) >>> 0;
    const lo =
      ((c.buf[c.pos + 4] << 24) | (c.buf[c.pos + 5] << 16) | (c.buf[c.pos + 6] << 8) | c.buf[c.pos + 7]) >>> 0;
    c.pos += 8;
    const v = hi * 0x100000000 + lo;
    if (!Number.isSafeInteger(v)) throw new Error("CBOR integer exceeds safe range");
    return v;
  }
  throw new Error(`unsupported CBOR additional info: ${ai}`);
}

function readItem(c: CborCursor): unknown {
  if (c.depth > 16) throw new Error("CBOR nesting too deep");
  if (c.pos >= c.buf.length) throw new Error("unexpected end of CBOR");
  const head = c.buf[c.pos++];
  const major = head >>> 5;
  const ai = head & 0x1f;
  c.depth++;
  try {
    if (major === 0) return readUint(c, ai);
    if (major === 1) return -1 - readUint(c, ai);
    if (major === 2) {
      const len = readUint(c, ai);
      if (len > c.buf.length - c.pos) throw new Error("truncated CBOR byte string");
      const out = c.buf.subarray(c.pos, c.pos + len);
      c.pos += len;
      return out;
    }
    if (major === 3) {
      const len = readUint(c, ai);
      if (len > c.buf.length - c.pos) throw new Error("truncated CBOR text string");
      const out = Buffer.from(c.buf.subarray(c.pos, c.pos + len)).toString("utf8");
      c.pos += len;
      return out;
    }
    if (major === 4) {
      const len = readUint(c, ai);
      if (len > 1024) throw new Error("CBOR array too large");
      const arr: unknown[] = [];
      for (let i = 0; i < len; i++) arr.push(readItem(c));
      return arr;
    }
    if (major === 5) {
      const len = readUint(c, ai);
      if (len > 1024) throw new Error("CBOR map too large");
      const map = new Map<unknown, unknown>();
      for (let i = 0; i < len; i++) {
        const k = readItem(c);
        const v = readItem(c);
        map.set(k, v);
      }
      return map;
    }
    if (major === 6) {
      readUint(c, ai); // tag number; unwrap payload
      return readItem(c);
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22 || ai === 23) return null;
      throw new Error(`unsupported CBOR simple/float value: ${ai}`);
    }
    throw new Error(`unsupported CBOR major type: ${major}`);
  } finally {
    c.depth--;
  }
}

/** Decode a single CBOR item and require all bytes to be consumed. */
export function decodeCbor(buf: Uint8Array): unknown {
  const c: CborCursor = { buf, pos: 0, depth: 0 };
  const value = readItem(c);
  if (c.pos !== buf.length) throw new Error("trailing bytes in CBOR");
  return value;
}

/** Decode the leading CBOR item from `buf` (ignoring trailing authenticator extensions). */
function decodeCborPrefix(buf: Uint8Array): unknown {
  const c: CborCursor = { buf, pos: 0, depth: 0 };
  return readItem(c);
}

// ------------------------------------------------------------------ Authenticator Data & COSE

export interface ParsedAuthData {
  rpIdHash: Uint8Array;
  flags: number;
  up: boolean;
  uv: boolean;
  at: boolean;
  signCount: number;
  aaguid?: string;
  credentialId?: Uint8Array;
  publicKeyRaw?: Uint8Array;
}

function coseP256ToRaw(cose: unknown): Uint8Array {
  if (!(cose instanceof Map)) throw new Error("COSE public key must be a CBOR map");
  const kty = cose.get(1);
  const alg = cose.get(3);
  const crv = cose.get(-1);
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (kty !== 2) throw new Error(`unsupported COSE key type ${String(kty)} (expected EC2=2)`);
  if (alg !== -7) throw new Error(`unsupported COSE algorithm ${String(alg)} (expected ES256=-7)`);
  if (crv !== 1) throw new Error(`unsupported COSE curve ${String(crv)} (expected P-256=1)`);
  if (!(x instanceof Uint8Array) || x.length !== 32) throw new Error("COSE P-256 x coordinate must be 32 bytes");
  if (!(y instanceof Uint8Array) || y.length !== 32) throw new Error("COSE P-256 y coordinate must be 32 bytes");
  const raw = Buffer.alloc(65);
  raw[0] = 0x04;
  raw.set(x, 1);
  raw.set(y, 33);
  // Validate the point lies on NIST P-256 via Node/OpenSSL.
  p256KeyObject(raw);
  return raw;
}

export function p256KeyObject(raw65: Uint8Array) {
  if (raw65.length !== 65 || raw65[0] !== 0x04) throw new Error("invalid uncompressed P-256 public key");
  const spki = Buffer.concat([P256_SPKI_PREFIX, raw65]);
  return createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function parseAuthData(authData: Uint8Array): ParsedAuthData {
  if (authData.length < 37) throw new Error("authenticatorData too short");
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const up = (flags & FLAG_UP) !== 0;
  const uv = (flags & FLAG_UV) !== 0;
  const at = (flags & FLAG_AT) !== 0;
  const signCount =
    ((authData[33] << 24) | (authData[34] << 16) | (authData[35] << 8) | authData[36]) >>> 0;

  if (!at) return { rpIdHash, flags, up, uv, at, signCount };

  if (authData.length < 55) throw new Error("attestedCredentialData too short");
  const aaguid = Buffer.from(authData.subarray(37, 53)).toString("hex");
  const credIdLen = (authData[53] << 8) | authData[54];
  if (credIdLen === 0 || credIdLen > 1024 || 55 + credIdLen >= authData.length) {
    throw new Error("invalid credentialId length in authenticatorData");
  }
  const credentialId = authData.subarray(55, 55 + credIdLen);
  const cose = decodeCborPrefix(authData.subarray(55 + credIdLen));
  const publicKeyRaw = coseP256ToRaw(cose);
  return { rpIdHash, flags, up, uv, at, signCount, aaguid, credentialId, publicKeyRaw };
}

// ------------------------------------------------------------------ Registration & Assertion Verification

const fromBase64Url = (s: string): Buffer => {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("invalid base64url encoding");
  return Buffer.from(s, "base64url");
};

interface ClientData {
  type?: unknown;
  challenge?: unknown;
  origin?: unknown;
  crossOrigin?: unknown;
}

function parseClientData(clientDataBytes: Buffer, expectedType: "webauthn.create" | "webauthn.get", expectedChallenge: string, expectedOrigin: string): string | null {
  let cd: ClientData;
  try {
    cd = parseJson(clientDataBytes.toString("utf8")) as ClientData;
  } catch {
    return "clientDataJSON is not valid JSON";
  }
  if (!cd || typeof cd !== "object" || Array.isArray(cd)) return "clientDataJSON must be a JSON object";
  if (cd.type !== expectedType) return `unexpected WebAuthn type "${String(cd.type)}"`;
  if (typeof cd.challenge !== "string" || !equalStrings(cd.challenge, expectedChallenge)) return "WebAuthn challenge mismatch";
  if (typeof cd.origin !== "string" || !equalStrings(cd.origin, expectedOrigin)) return `WebAuthn origin mismatch (got "${String(cd.origin)}")`;
  if (cd.crossOrigin === true) return "cross-origin WebAuthn requests are refused";
  return null;
}

export interface RegistrationInput {
  clientDataJSON: string;
  attestationObject: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}

export type RegistrationResult =
  | { ok: true; credentialId: string; publicKey: string; signCount: number; aaguid: string }
  | { ok: false; reason: string };

export function verifyWebAuthnRegistration(input: RegistrationInput): RegistrationResult {
  try {
    const clientDataBytes = fromBase64Url(input.clientDataJSON);
    const cdErr = parseClientData(clientDataBytes, "webauthn.create", input.expectedChallenge, input.expectedOrigin);
    if (cdErr) return { ok: false, reason: cdErr };

    const attObj = decodeCbor(fromBase64Url(input.attestationObject));
    if (!(attObj instanceof Map)) return { ok: false, reason: "attestationObject must be a CBOR map" };
    const authData = attObj.get("authData");
    if (!(authData instanceof Uint8Array)) return { ok: false, reason: "attestationObject missing authData" };

    const parsed = parseAuthData(authData);
    if (!equalBytes(parsed.rpIdHash, sha256(input.expectedRpId))) return { ok: false, reason: "WebAuthn rpIdHash mismatch" };
    if (!parsed.up) return { ok: false, reason: "WebAuthn user-present (UP) flag not set" };
    if (!parsed.uv) return { ok: false, reason: "WebAuthn user-verified (UV) flag not set — biometric or device PIN verification is required" };
    if (!parsed.at || !parsed.credentialId || !parsed.publicKeyRaw) {
      return { ok: false, reason: "attested credential data missing" };
    }

    return {
      ok: true,
      credentialId: Buffer.from(parsed.credentialId).toString("base64url"),
      publicKey: Buffer.from(parsed.publicKeyRaw).toString("base64url"),
      signCount: parsed.signCount,
      aaguid: parsed.aaguid ?? "",
    };
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
}

export interface AssertionInput {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  credential: Pick<WebAuthnDevice, "publicKey" | "signCount">;
  /** Require biometric/PIN user verification (`UV=1`). Defaults to true. */
  requireUv?: boolean;
}

export type AssertionResult =
  | { ok: true; signCount: number; uv: boolean }
  | { ok: false; reason: string };

export function verifyWebAuthnAssertion(input: AssertionInput): AssertionResult {
  try {
    const clientDataBytes = fromBase64Url(input.clientDataJSON);
    const cdErr = parseClientData(clientDataBytes, "webauthn.get", input.expectedChallenge, input.expectedOrigin);
    if (cdErr) return { ok: false, reason: cdErr };

    const authDataBytes = fromBase64Url(input.authenticatorData);
    const sigBytes = fromBase64Url(input.signature);
    if (sigBytes.length < 8 || sigBytes.length > 128) return { ok: false, reason: "invalid ECDSA signature length" };

    const parsed = parseAuthData(authDataBytes);
    if (!equalBytes(parsed.rpIdHash, sha256(input.expectedRpId))) return { ok: false, reason: "WebAuthn rpIdHash mismatch" };
    if (!parsed.up) return { ok: false, reason: "WebAuthn user-present (UP) flag not set" };
    if (input.requireUv !== false && !parsed.uv) {
      return { ok: false, reason: "WebAuthn user-verified (UV) flag not set — Face ID / Touch ID / fingerprint verification is required" };
    }
    // W3C WebAuthn §7.2 step 17: synced passkeys may report 0 on every use,
    // while hardware keys that maintain a counter must strictly advance.
    if ((input.credential.signCount > 0 || parsed.signCount > 0) && parsed.signCount <= input.credential.signCount) {
      return { ok: false, reason: `WebAuthn signCount did not advance (${parsed.signCount} <= ${input.credential.signCount})` };
    }

    const signed = Buffer.concat([authDataBytes, sha256(clientDataBytes)]);
    const keyObj = p256KeyObject(fromBase64Url(input.credential.publicKey));
    const valid = cryptoVerify("sha256", signed, keyObj, sigBytes);
    if (!valid) return { ok: false, reason: "WebAuthn ES256 signature verification failed" };

    return { ok: true, signCount: parsed.signCount, uv: parsed.uv };
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
}

// ------------------------------------------------------------------ Native Hardware Keystore (Android / iOS) Verification

export interface NativeRegistrationInput {
  /** Base64url 65-byte uncompressed NIST P-256 public key (0x04 || x || y). */
  publicKey: string;
  /** Base64url ASN.1 DER ECDSA-SHA256 signature over `hush/native-register/v1\n<rpId>\n<challenge>`. */
  signature: string;
  expectedChallenge: string;
  expectedRpId: string;
}

export type NativeRegistrationResult =
  | { ok: true; publicKey: string }
  | { ok: false; reason: string };

export function verifyNativeRegistration(input: NativeRegistrationInput): NativeRegistrationResult {
  try {
    const rawPub = fromBase64Url(input.publicKey);
    const sigBytes = fromBase64Url(input.signature);
    if (sigBytes.length < 8 || sigBytes.length > 128) {
      return { ok: false, reason: "invalid ECDSA signature length" };
    }
    const keyObj = p256KeyObject(rawPub);
    const payload = Buffer.from(`hush/native-register/v1\n${input.expectedRpId}\n${input.expectedChallenge}`, "utf8");
    const valid = cryptoVerify("sha256", payload, keyObj, sigBytes);
    if (!valid) return { ok: false, reason: "native hardware key proof-of-possession signature failed" };
    return { ok: true, publicKey: rawPub.toString("base64url") };
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
}

export interface NativeAssertionInput {
  /** Base64url 65-byte uncompressed NIST P-256 public key stored at pairing. */
  publicKey: string;
  /** Base64url ASN.1 DER ECDSA-SHA256 signature from hardware biometric keystore. */
  signature: string;
  expectedChallenge: string;
  expectedRpId: string;
  /** Domain separation tag (defaults to "hush/native-approval/v1"). */
  domain?: string;
}

export type NativeAssertionResult = { ok: true } | { ok: false; reason: string };

export function verifyNativeAssertion(input: NativeAssertionInput): NativeAssertionResult {
  try {
    const rawPub = fromBase64Url(input.publicKey);
    const sigBytes = fromBase64Url(input.signature);
    if (sigBytes.length < 8 || sigBytes.length > 128) {
      return { ok: false, reason: "invalid ECDSA signature length" };
    }
    const keyObj = p256KeyObject(rawPub);
    const domain = input.domain ?? "hush/native-approval/v1";
    const payload = Buffer.from(`${domain}\n${input.expectedRpId}\n${input.expectedChallenge}`, "utf8");
    const valid = cryptoVerify("sha256", payload, keyObj, sigBytes);
    if (!valid) return { ok: false, reason: "native biometric ECDSA signature verification failed" };
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
}

// ------------------------------------------------------------------ Challenge Binding

export interface ApprovalChallengeInput {
  id: string;
  action: string;
  summary: string;
  detail: string[];
  code: string;
  decision: "once" | "session";
  nonce: string;
  expires: number;
}

/**
 * Deterministic 32-byte WebAuthn challenge (base64url) binding the passkey
 * signature to every visible field of the approval prompt plus the chosen
 * decision (`once` vs `session`) and a single-use server nonce.
 */
export function approvalChallenge(p: ApprovalChallengeInput): string {
  const canonical = JSON.stringify([
    p.id,
    p.action,
    p.summary,
    p.detail,
    p.code,
    p.decision,
    p.nonce,
    p.expires,
  ]);
  return createHash("sha256")
    .update("hush/webauthn/approval/v1\n")
    .update(canonical)
    .digest("base64url");
}

// ------------------------------------------------------------------ Device Store (~/.hush/webauthn-devices.json)

export type MobileApproverKind = "webauthn" | "native-android" | "native-ios";

export interface WebAuthnDevice {
  /** Base64url credentialId returned by the authenticator (or `native_...` for native keystore apps). */
  id: string;
  /** Human-readable device label, e.g. "Omar's Pixel" or "MacBook Pro". */
  name: string;
  /** Authenticator kind; omitted defaults to browser/OS WebAuthn passkey. */
  kind?: MobileApproverKind;
  /** Relying Party ID (tailnet DNS name or "localhost"). */
  rpId: string;
  /** Exact origin ("https://host.ts.net:8789" or "http://localhost:8789"). */
  origin: string;
  /** Base64url 65-byte uncompressed P-256 public key. */
  publicKey: string;
  signCount: number;
  aaguid?: string;
  /** SHA-256 hex digest of the per-device bearer token (for SSE, status, & Deny). */
  tokenHash: string;
  pairedAt: string;
  /** Optional Tailnet logins this device answers broker requests for. */
  for?: string[];
}

const devicesPath = (): string => join(hushHome(), "webauthn-devices.json");

export function hashDeviceToken(token: string): string {
  return createHash("sha256").update("hush/webauthn/token/v1\n").update(token).digest("hex");
}

export function loadWebAuthnDevices(): WebAuthnDevice[] {
  const path = devicesPath();
  if (!existsSync(path)) return [];
  try {
    const raw = parseJson(readFileSync(path, "utf8"));
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (d): d is WebAuthnDevice =>
        Boolean(d) &&
        typeof d === "object" &&
        typeof d.id === "string" &&
        typeof d.name === "string" &&
        typeof d.rpId === "string" &&
        typeof d.origin === "string" &&
        typeof d.publicKey === "string" &&
        typeof d.signCount === "number" &&
        typeof d.tokenHash === "string",
    );
  } catch {
    return [];
  }
}

function writeWebAuthnDevices(devices: WebAuthnDevice[]): void {
  const path = devicesPath();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileAtomic(path, JSON.stringify(devices, null, 2) + "\n", 0o600);
  restrictToOwner(path);
}

export function saveWebAuthnDevice(device: WebAuthnDevice): void {
  const all = loadWebAuthnDevices().filter((d) => d.id !== device.id);
  all.push(device);
  writeWebAuthnDevices(all);
}

export function updateWebAuthnSignCount(credentialId: string, signCount: number): void {
  const all = loadWebAuthnDevices();
  let changed = false;
  for (const d of all) {
    if (d.id === credentialId && signCount > d.signCount) {
      d.signCount = signCount;
      changed = true;
    }
  }
  if (changed) writeWebAuthnDevices(all);
}

export function removeWebAuthnDevice(nameOrId: string): WebAuthnDevice | null {
  const all = loadWebAuthnDevices();
  const idx = all.findIndex((d) => d.name === nameOrId || d.id === nameOrId);
  if (idx < 0) return null;
  const [gone] = all.splice(idx, 1);
  writeWebAuthnDevices(all);
  return gone;
}

export function matchWebAuthnDeviceByToken(token: string, rpId?: string): WebAuthnDevice | null {
  if (!token) return null;
  const hash = Buffer.from(hashDeviceToken(token), "hex");
  for (const d of loadWebAuthnDevices()) {
    if (rpId && d.rpId !== rpId) continue;
    const expected = Buffer.from(d.tokenHash, "hex");
    if (expected.length === hash.length && timingSafeEqual(expected, hash)) return d;
  }
  return null;
}

export function webAuthnDevicesFor(approverFor?: string, rpId?: string): WebAuthnDevice[] {
  const all = loadWebAuthnDevices().filter((d) => !rpId || d.rpId === rpId);
  if (approverFor) {
    const dedicated = all.filter((d) => d.for?.includes(approverFor));
    if (dedicated.length) return dedicated;
  }
  return all.filter((d) => !d.for?.length);
}
