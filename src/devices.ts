/**
 * Global Trusted Devices Mesh — multi-machine encrypted library sync and
 * cross-device biometric unlock over Tailnet or LAN.
 *
 * Security invariants:
 *   - Tailnet-first binding: when Tailscale is up, the server binds strictly to
 *     the WireGuard `100.x.y.z` interface (unless `--allow-lan` is explicitly
 *     requested), preventing exposure on public/coffee-shop Wi-Fi, and pins
 *     each Tailnet peer's immutable `tailscale whois` StableID.
 *   - Network proximity is strictly a reachability boundary, never auth on its
 *     own. Public Internet IPs and cloud metadata (169.254.0.0/16) are refused,
 *     and any `/mesh/*` request carrying a browser `Origin` header is rejected.
 *   - Zero-knowledge pairing (`/mesh/join`): the 256-bit pairing secret NEVER
 *     travels over the wire. Joiners prove knowledge via HMAC-SHA256 bound to a
 *     fresh nonce + Ed25519 proof-of-possession signature; the host enforces a
 *     single-use mutex, auto-burns pairing after 5 bad attempts, and displays a
 *     matching 6-digit safety code on the human approval prompt.
 *   - E2E LAN envelope encryption (`hush/mesh-box/v1`): vault sync and approval
 *     payloads are sealed with ephemeral X25519 + HKDF-SHA256 + AES-256-GCM to
 *     the peer's transport public key so even key names and command summaries
 *     stay hidden on plain Wi-Fi.
 *   - Strict grant & backup hygiene: unlock grants require real biometry
 *     (Touch ID / Windows Hello / WebAuthn UV=1), cap at 1 hour, must be pushed
 *     by their own issuer (`issuedBySpk === sender.spk`), respect optional
 *     `requireRemoteUnlock` on headless machines, and never auto-approve
 *     plaintext reveals or vault mutations.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { hostname, networkInterfaces } from "node:os";
import {
  canonicalJson,
  decodePub,
  decodeSpk,
  encodePqPub,
  encodePub,
  encodeSpk,
  verifySignature,
  type Identity,
  type Opener,
  type Signer,
} from "./crypto.ts";
import { hushHome, publicKeyOf, requireIdentity, signerFor } from "./identity.ts";
import { parseJson } from "./json.ts";
import { globalVaultName, globalVaultPath, openGlobal } from "./library.ts";
import { mergeVaults } from "./merge.ts";
import { restrictToOwner } from "./platform.ts";
import { qrMatrix } from "./qr.ts";
import { loadDevice } from "./relay.ts";
import { cachedWhois, tailnetCert, tailnetIPv4, tailnetName, type TailnetCaller } from "./tailscale.ts";
import { ValidationError, Vault, type VaultFile } from "./vault.ts";
import { writeFileAtomic } from "./vault-files.ts";
import { recordTrusted } from "./integrity.ts";
import { authenticate, biometryStatus, type BiometryResult } from "./biometry.ts";
import {
  WebAuthnHub,
  loadNotifyUrl,
  requestWebAuthnApproval,
  saveNotifyUrl,
  setActiveWebAuthnHub,
  webAuthnApprovalAvailable,
} from "./approvals-web.ts";
import { loadWebAuthnDevices, removeWebAuthnDevice, type WebAuthnDevice } from "./webauthn.ts";

export const DEFAULT_MESH_PORT = 8790;
export const DEFAULT_UNLOCK_TTL_SECONDS = 900;
export const MAX_UNLOCK_TTL_SECONDS = 3600;

const PAIRING_PREFIX = "hushdev1:";
const REQ_WINDOW_MS = 60_000;
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_REVOKED_GRANTS = 128;
const MAX_NONCE_CACHE = 512;
const MAX_PAIRING_FAILURES = 5;
const MAX_CONCURRENT_APPROVALS = 4;

/** RFC 8410 PKCS#8 header for a raw 32-byte X25519 private key. */
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

export type NetworkScope = "tailnet" | "lan" | "loopback";
export type PeerScope = "tailnet" | "lan";

export interface MeshBox {
  v: 1;
  epk: string;
  iv: string;
  ct: string;
  tag: string;
}

export interface TrustedDevice {
  id: string;
  name: string;
  spk: string;
  /** X25519 transport public key (`hush_pk_...`) for E2E envelope encryption on LAN/Tailnet. */
  xpk?: string;
  pk: string;
  url: string;
  scope: PeerScope;
  pairedAt: string;
  lastSeen?: string;
  lastSync?: string;
  vaultRecipient?: string;
  /** Immutable Tailscale node StableID pinned at pair time when connected over Tailnet. */
  tailnetStableId?: string;
  tailnetLogin?: string;
}

export interface MeshUnlockGrant {
  v: 1;
  grantId: string;
  issuedBy: string;
  issuedBySpk: string;
  scope: PeerScope;
  via: "biometry" | "passkey";
  issuedAt: number;
  expiresAt: number;
  sig: string;
}

export interface PairingCodePayload {
  u: string;
  s: string;
  k: string;
  /** Host X25519 transport public key (`hush_pk_...`). */
  x?: string;
  n: string;
  sc: PeerScope;
}

export interface MeshState {
  grant?: MeshUnlockGrant;
  revoked: string[];
  serverUrl?: string;
  serverPid?: number;
  /** When true (recommended for headless machines), refuse self-signed software unlocks; only accept remote trusted devices or WebAuthn passkeys. */
  requireRemoteUnlock?: boolean;
}

export interface MeshSyncSummary {
  synced: string[];
  skipped: string[];
  addedKeys: number;
  updatedKeys: number;
  conflicts: number;
  errors: { device: string; error: string }[];
}

export interface MeshPeerApprovalRequest {
  action: string;
  summary: string;
  detail: string[];
  code: string;
  ttlSeconds: number | null;
  biometry: boolean;
}

export interface MeshPeerApprovalOutcome {
  decision: "once" | "session" | "deny" | "timeout";
  via: "biometry" | "dialog" | "none";
  device?: string;
  note?: string;
}

// ------------------------------------------------------------------ paths & helpers

const devicesFile = (): string => join(hushHome(), "trusted-devices.json");
const meshStateFile = (): string => join(hushHome(), "mesh-state.json");
const meshBaseFile = (): string => join(dirname(globalVaultPath()), "mesh-base.json");

const sha256Hex = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function writeOwnerFile(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileAtomic(path, text, 0o600);
  restrictToOwner(path);
}

function readJsonFile<T>(path: string, fallback: T): T {
  try {
    return parseJson(readFileSync(path, "utf8")) as T;
  } catch {
    return fallback;
  }
}

export function meshDeviceId(spk: string): string {
  return sha256Hex(spk).slice(0, 16);
}

export function defaultDeviceName(): string {
  return hostname().replace(/\.local$/i, "").split(".")[0] || "this-device";
}

/** Preferred vault encryption key for this identity: post-quantum X-Wing when present. */
export function preferredVaultPubKey(id: Opener): string {
  return id.pq ? encodePqPub(id.pq.pub) : publicKeyOf(id);
}

/** Stable Ed25519 signer for this device, derived from (or stored beside) the hush identity. */
export function meshSigner(id: Opener = requireIdentity()): Signer {
  const s = signerFor(id, true);
  if (!s) throw new ValidationError("Could not create a device signing key for this identity.");
  return s;
}

/**
 * Stable X25519 transport key pair for end-to-end mesh envelope encryption.
 * Derived via HKDF from the software key when present, or stored in ~/.hush/relay/device.json
 * for hardware-only identities.
 */
export function meshTransportKey(id: Opener = requireIdentity()): Identity {
  if (id.pub && id.priv) {
    const seed = Buffer.from(hkdfSync("sha256", id.priv, Buffer.from("hush/mesh-box/v1"), Buffer.from("x25519"), 32));
    const priv = createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
    const jwk = createPublicKey(priv).export({ format: "jwk" }) as { x: string };
    return { pub: Buffer.from(jwk.x, "base64url"), priv: seed };
  }
  return loadDevice(true)!.x;
}

/** Seal a UTF-8 JSON payload to a peer's X25519 transport key (`hush/mesh-box/v1`). */
export function sealMeshEnvelope(plaintext: string, recipientXpk: string, aad: string): MeshBox {
  const recipientPub = decodePub(recipientXpk);
  const eph = generateKeyPairSync("x25519");
  const ephJwk = eph.privateKey.export({ format: "jwk" }) as { x: string };
  const ephPub = Buffer.from(ephJwk.x, "base64url");
  const peerKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: recipientPub.toString("base64url") }, format: "jwk" });
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: peerKey });
  const key = Buffer.from(
    hkdfSync("sha256", shared, Buffer.concat([ephPub, recipientPub]), Buffer.from("hush/mesh-box/v1/key"), 32),
  );
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`hush/mesh-box/v1|${aad}`, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    v: 1,
    epk: encodePub(ephPub),
    iv: iv.toString("base64url"),
    ct: ct.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url"),
  };
}

/** Open a sealed `hush/mesh-box/v1` envelope using this device's X25519 transport key. */
export function openMeshEnvelope(box: MeshBox, myX: Identity, aad: string): string {
  if (!box || box.v !== 1 || typeof box.epk !== "string" || typeof box.iv !== "string" || typeof box.ct !== "string" || typeof box.tag !== "string") {
    throw new ValidationError("Malformed encrypted mesh envelope.");
  }
  const ephPub = decodePub(box.epk);
  const iv = Buffer.from(box.iv, "base64url");
  const tag = Buffer.from(box.tag, "base64url");
  const ct = Buffer.from(box.ct, "base64url");
  if (iv.length !== 12 || tag.length !== 16) throw new ValidationError("Invalid mesh envelope IV or auth tag.");
  const myPriv = createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, myX.priv]), format: "der", type: "pkcs8" });
  const ephKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: ephPub.toString("base64url") }, format: "jwk" });
  const shared = diffieHellman({ privateKey: myPriv, publicKey: ephKey });
  const key = Buffer.from(
    hkdfSync("sha256", shared, Buffer.concat([ephPub, myX.pub]), Buffer.from("hush/mesh-box/v1/key"), 32),
  );
  const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(`hush/mesh-box/v1|${aad}`, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

function isMeshBox(x: unknown): x is MeshBox {
  const b = x as MeshBox;
  return Boolean(b) && b.v === 1 && typeof b.epk === "string" && typeof b.iv === "string" && typeof b.ct === "string" && typeof b.tag === "string";
}

/**
 * Deterministic 6-digit visual safety code shared by both host and joiner during pairing,
 * bound to both Ed25519 keys and the out-of-band pairing secret.
 */
export function pairingSafetyCode(hostSpk: string, joinerSpk: string, secret: string): string {
  const digest = createHmac("sha256", Buffer.from(secret, "base64url"))
    .update(`hush/mesh-safety/v1\n${hostSpk}\n${joinerSpk}`)
    .digest();
  const n = digest.readUInt32BE(0) % 1_000_000;
  const digits = String(n).padStart(6, "0");
  return `${digits.slice(0, 3)} ${digits.slice(3)}`;
}

/** Render a crisp, high-contrast QR code SVG data URI for inline <img> tags (CSP img-src data: safe). */
export function qrToSvgDataUri(text: string): string {
  const m = qrMatrix(text, "M");
  const quiet = 2;
  const size = m.length + quiet * 2;
  const parts: string[] = [];
  for (let y = 0; y < m.length; y++) {
    for (let x = 0; x < m.length; x++) {
      if (m[y][x]) parts.push(`M${x + quiet} ${y + quiet}h1v1h-1z`);
    }
  }
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">` +
    `<rect width="${size}" height="${size}" fill="#ffffff"/>` +
    `<path fill="#111111" d="${parts.join("")}"/></svg>`;
  return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
}

// ------------------------------------------------------------------ network scope

function stripMappedIp(raw: string): string {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  return trimmed.startsWith("::ffff:") ? trimmed.slice(7) : trimmed;
}

function parseIPv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

/**
 * Classify an IP address as loopback, Tailnet, or LAN.
 * Public Internet IPs and cloud metadata link-local (169.254.0.0/16) return null.
 */
export function classifyRemoteIp(rawIp: string | undefined): NetworkScope | null {
  if (!rawIp) return null;
  const ip = stripMappedIp(rawIp);
  if (!ip) return null;
  if (ip === "::1") return "loopback";

  const v4 = parseIPv4(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 127) return "loopback";
    if (a === 169 && b === 254) return null; // link-local / cloud metadata — never trusted
    if (a === 100 && b >= 64 && b <= 127) return "tailnet"; // Tailscale CGNAT 100.64.0.0/10
    if (a === 10) return "lan";
    if (a === 172 && b >= 16 && b <= 31) return "lan";
    if (a === 192 && b === 168) return "lan";
    return null;
  }

  // IPv6 Tailscale ULA prefix (fd7a:115c:a1e0::/48)
  if (ip.startsWith("fd7a:115c:a1e0:")) return "tailnet";
  // IPv6 ULA (fc00::/7) and link-local (fe80::/10)
  if (/^f[cd][0-9a-f]{2}:/i.test(ip) || /^fe[89ab][0-9a-f]:/i.test(ip)) return "lan";
  return null;
}

/** Ensure an outbound peer URL points only at Tailnet, LAN, or loopback (blocks SSRF / public Internet). */
export function assertPrivatePeerUrl(raw: string): { url: string; scope: PeerScope } {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new ValidationError(`Not a valid peer URL: "${raw}"`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new ValidationError("Peer URL must use http:// or https://");
  }
  if (u.username || u.password) {
    throw new ValidationError("Peer URL must not contain credentials");
  }
  const host = u.hostname.toLowerCase();
  const cleanOrigin = `${u.protocol}//${u.host}`;
  if (host.endsWith(".ts.net")) {
    return { url: cleanOrigin, scope: "tailnet" };
  }
  if (host === "localhost") {
    return { url: cleanOrigin, scope: "lan" };
  }
  const cls = classifyRemoteIp(host);
  if (cls === "tailnet") return { url: cleanOrigin, scope: "tailnet" };
  if (cls === "lan" || cls === "loopback") return { url: cleanOrigin, scope: "lan" };
  throw new ValidationError(
    `Refusing to connect to public host "${host}" — trusted devices only communicate over your Tailnet or local network (LAN).`,
  );
}

/** Pick this machine's best RFC1918 LAN IPv4 address (excluding loopback, Tailscale, and link-local). */
export function detectLanIPv4(): string | null {
  const ifaces = networkInterfaces();
  const candidates: string[] = [];
  for (const entries of Object.values(ifaces)) {
    for (const info of entries ?? []) {
      if (info.internal || info.family !== "IPv4") continue;
      if (classifyRemoteIp(info.address) === "lan") candidates.push(info.address);
    }
  }
  candidates.sort((a, b) => {
    const rank = (ip: string) => (ip.startsWith("192.168.") ? 0 : ip.startsWith("10.") ? 1 : 2);
    return rank(a) - rank(b);
  });
  return candidates[0] ?? null;
}

export function detectNetworkInfo(): {
  name: string;
  tailnetDns: string | null;
  tailnetIp: string | null;
  lanIp: string | null;
  scope: PeerScope;
} {
  const tailnetDns = tailnetName();
  const tailnetIp = tailnetIPv4();
  const lanIp = detectLanIPv4();
  return {
    name: defaultDeviceName(),
    tailnetDns,
    tailnetIp,
    lanIp,
    scope: tailnetDns || tailnetIp ? "tailnet" : "lan",
  };
}

// ------------------------------------------------------------------ storage

function isTrustedDevice(x: unknown): x is TrustedDevice {
  const d = x as TrustedDevice;
  return (
    Boolean(d) &&
    typeof d.id === "string" &&
    typeof d.name === "string" &&
    typeof d.spk === "string" &&
    typeof d.pk === "string" &&
    typeof d.url === "string" &&
    (d.scope === "tailnet" || d.scope === "lan") &&
    typeof d.pairedAt === "string"
  );
}

export function loadTrustedDevices(): TrustedDevice[] {
  const raw = readJsonFile<unknown>(devicesFile(), []);
  return Array.isArray(raw) ? raw.filter(isTrustedDevice) : [];
}

function writeTrustedDevices(list: TrustedDevice[]): void {
  writeOwnerFile(devicesFile(), JSON.stringify(list, null, 2) + "\n");
}

export function saveTrustedDevice(dev: TrustedDevice): TrustedDevice {
  const list = loadTrustedDevices().filter((d) => d.id !== dev.id && d.spk !== dev.spk);
  list.push(dev);
  list.sort((a, b) => a.name.localeCompare(b.name));
  writeTrustedDevices(list);
  return dev;
}

export function removeTrustedDeviceRecord(idOrName: string): TrustedDevice | null {
  const list = loadTrustedDevices();
  const match = list.find((d) => d.id === idOrName || d.name.toLowerCase() === idOrName.toLowerCase());
  if (!match) return null;
  writeTrustedDevices(list.filter((d) => d.id !== match.id));
  return match;
}

function isMeshUnlockGrant(x: unknown): x is MeshUnlockGrant {
  const g = x as MeshUnlockGrant;
  return (
    Boolean(g) &&
    g.v === 1 &&
    typeof g.grantId === "string" &&
    g.grantId.length >= 16 &&
    typeof g.issuedBy === "string" &&
    typeof g.issuedBySpk === "string" &&
    (g.scope === "tailnet" || g.scope === "lan") &&
    (g.via === "biometry" || g.via === "passkey") &&
    typeof g.issuedAt === "number" &&
    typeof g.expiresAt === "number" &&
    typeof g.sig === "string"
  );
}

export function loadMeshState(): MeshState {
  const raw = readJsonFile<Partial<MeshState>>(meshStateFile(), {});
  const revoked = Array.isArray(raw.revoked) ? raw.revoked.filter((x): x is string => typeof x === "string") : [];
  return {
    ...(isMeshUnlockGrant(raw.grant) ? { grant: raw.grant } : {}),
    revoked: revoked.slice(-MAX_REVOKED_GRANTS),
    ...(typeof raw.serverUrl === "string" ? { serverUrl: raw.serverUrl } : {}),
    ...(typeof raw.serverPid === "number" ? { serverPid: raw.serverPid } : {}),
    ...(raw.requireRemoteUnlock === true ? { requireRemoteUnlock: true } : {}),
  };
}

function saveMeshState(state: MeshState): void {
  const clean: MeshState = {
    ...(state.grant ? { grant: state.grant } : {}),
    revoked: state.revoked.slice(-MAX_REVOKED_GRANTS),
    ...(state.serverUrl ? { serverUrl: state.serverUrl } : {}),
    ...(state.serverPid ? { serverPid: state.serverPid } : {}),
    ...(state.requireRemoteUnlock ? { requireRemoteUnlock: true } : {}),
  };
  writeOwnerFile(meshStateFile(), JSON.stringify(clean, null, 2) + "\n");
}

/** Toggle strict remote-biometry mode (recommended on headless machines without local Touch ID). */
export function setRequireRemoteUnlock(enabled: boolean): MeshState {
  const st = loadMeshState();
  const next: MeshState = { ...st, ...(enabled ? { requireRemoteUnlock: true } : {}) };
  if (!enabled) delete next.requireRemoteUnlock;
  saveMeshState(next);
  return next;
}

function loadMeshBase(): VaultFile | null {
  const path = meshBaseFile();
  if (!existsSync(path)) return null;
  try {
    return parseJson(readFileSync(path, "utf8")) as VaultFile;
  } catch {
    return null;
  }
}

function saveMeshBase(data: VaultFile): void {
  writeOwnerFile(meshBaseFile(), JSON.stringify(data, null, 2) + "\n");
}

function meshBaseHash(): string {
  const path = meshBaseFile();
  if (!existsSync(path)) return "";
  try {
    return sha256Hex(readFileSync(path, "utf8"));
  } catch {
    return "";
  }
}

// ------------------------------------------------------------------ pairing codes & crypto

export function encodePairingCode(payload: PairingCodePayload): string {
  return PAIRING_PREFIX + Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

export function decodePairingCode(raw: string): PairingCodePayload {
  const text = raw.trim();
  if (!text.startsWith(PAIRING_PREFIX)) {
    throw new ValidationError(`Invalid pairing code — expected a code starting with "${PAIRING_PREFIX}"`);
  }
  let parsed: Partial<PairingCodePayload>;
  try {
    parsed = parseJson(Buffer.from(text.slice(PAIRING_PREFIX.length), "base64url").toString("utf8")) as Partial<PairingCodePayload>;
  } catch {
    throw new ValidationError("Pairing code could not be decoded.");
  }
  if (
    typeof parsed.u !== "string" ||
    typeof parsed.s !== "string" ||
    parsed.s.length < 32 ||
    typeof parsed.k !== "string" ||
    typeof parsed.n !== "string" ||
    (parsed.sc !== "tailnet" && parsed.sc !== "lan")
  ) {
    throw new ValidationError("Pairing code is incomplete or corrupted.");
  }
  decodeSpk(parsed.k);
  if (parsed.x !== undefined) {
    if (typeof parsed.x !== "string") throw new ValidationError("Pairing code transport key is malformed.");
    decodePub(parsed.x);
  }
  const { url } = assertPrivatePeerUrl(parsed.u);
  return {
    u: url,
    s: parsed.s,
    k: parsed.k,
    ...(parsed.x ? { x: parsed.x } : {}),
    n: parsed.n.slice(0, 64),
    sc: parsed.sc,
  };
}

function joinRequestMac(
  secret: string,
  fields: { hostSpk: string; spk: string; xpk: string; pk: string; name: string; url: string; joinNonce: string },
): string {
  return createHmac("sha256", Buffer.from(secret, "base64url"))
    .update(
      `hush/mesh-join-req/v2\n${fields.hostSpk}\n${fields.spk}\n${fields.xpk}\n${fields.pk}\n${fields.name}\n${fields.url}\n${fields.joinNonce}`,
    )
    .digest("base64url");
}

function joinPopPayload(fields: { hostSpk: string; spk: string; xpk: string; pk: string; joinNonce: string }): string {
  return `hush/mesh-join-pop/v2\n${fields.hostSpk}\n${fields.spk}\n${fields.xpk}\n${fields.pk}\n${fields.joinNonce}`;
}

function joinResponseMac(
  secret: string,
  fields: { hostSpk: string; hostXpk: string; hostPk: string; hostName: string; vaultHash: string; joinNonce: string },
): string {
  return createHmac("sha256", Buffer.from(secret, "base64url"))
    .update(
      `hush/mesh-join-res/v2\n${fields.hostSpk}\n${fields.hostXpk}\n${fields.hostPk}\n${fields.hostName}\n${fields.vaultHash}\n${fields.joinNonce}`,
    )
    .digest("base64url");
}

function canonicalRequest(method: string, path: string, ts: string, nonce: string, bodyHash: string): string {
  return `hush/mesh-req/v1\n${method.toUpperCase()}\n${path}\n${ts}\n${nonce}\n${bodyHash}`;
}

function signText(signer: Signer, payload: string): string {
  return signer.sign(Buffer.from(payload, "utf8")).toString("base64url");
}

function verifyText(spkBuf: Buffer, payload: string, sig: string): boolean {
  try {
    return verifySignature(spkBuf, Buffer.from(payload, "utf8"), Buffer.from(sig, "base64url"));
  } catch {
    return false;
  }
}

export function signMeshRequest(signer: Signer, method: string, path: string, body: string): Record<string, string> {
  const ts = String(Date.now());
  const nonce = randomBytes(16).toString("base64url");
  const bodyHash = sha256Hex(body);
  const sig = signText(signer, canonicalRequest(method, path, ts, nonce, bodyHash));
  return {
    "x-hush-spk": encodeSpk(signer.spk),
    "x-hush-ts": ts,
    "x-hush-nonce": nonce,
    "x-hush-sig": sig,
  };
}

export function verifyMeshRequest(
  headers: IncomingMessage["headers"],
  method: string,
  path: string,
  body: string,
  trusted: readonly TrustedDevice[],
  selfSpk: string,
  seenNonces: Map<string, number>,
): { ok: true; device: TrustedDevice | "self" } | { ok: false; reason: string } {
  const spk = typeof headers["x-hush-spk"] === "string" ? headers["x-hush-spk"] : "";
  const tsRaw = typeof headers["x-hush-ts"] === "string" ? headers["x-hush-ts"] : "";
  const nonce = typeof headers["x-hush-nonce"] === "string" ? headers["x-hush-nonce"] : "";
  const sig = typeof headers["x-hush-sig"] === "string" ? headers["x-hush-sig"] : "";

  if (!spk || !tsRaw || !nonce || !sig) {
    return { ok: false, reason: "missing device signature headers" };
  }
  const ts = Number(tsRaw);
  const now = Date.now();
  if (!Number.isFinite(ts) || Math.abs(now - ts) > REQ_WINDOW_MS) {
    return { ok: false, reason: "request timestamp outside replay window" };
  }
  if (nonce.length < 16 || nonce.length > 128) {
    return { ok: false, reason: "invalid nonce" };
  }
  for (const [k, exp] of seenNonces) if (exp <= now) seenNonces.delete(k);
  const nonceKey = `${spk}:${nonce}`;
  if (seenNonces.has(nonceKey)) {
    return { ok: false, reason: "replayed request nonce" };
  }

  let device: TrustedDevice | "self" | undefined;
  if (safeEqual(spk, selfSpk)) {
    device = "self";
  } else {
    device = trusted.find((d) => safeEqual(d.spk, spk));
  }
  if (!device) {
    return { ok: false, reason: "device is not in your trusted devices list" };
  }

  let spkBuf: Buffer;
  try {
    spkBuf = decodeSpk(spk);
  } catch {
    return { ok: false, reason: "malformed signing key" };
  }
  const payload = canonicalRequest(method, path, tsRaw, nonce, sha256Hex(body));
  if (!verifyText(spkBuf, payload, sig)) {
    return { ok: false, reason: "invalid Ed25519 device signature" };
  }

  if (seenNonces.size >= MAX_NONCE_CACHE) {
    const oldest = seenNonces.keys().next().value;
    if (oldest !== undefined) seenNonces.delete(oldest);
  }
  seenNonces.set(nonceKey, now + REQ_WINDOW_MS * 2);
  return { ok: true, device };
}

function canonicalGrantPayload(grant: Omit<MeshUnlockGrant, "sig">): string {
  return (
    "hush/mesh-unlock/v1\n" +
    canonicalJson({
      v: grant.v,
      grantId: grant.grantId,
      issuedBy: grant.issuedBy,
      issuedBySpk: grant.issuedBySpk,
      scope: grant.scope,
      via: grant.via,
      issuedAt: grant.issuedAt,
      expiresAt: grant.expiresAt,
    })
  );
}

export function issueMeshUnlockGrant(
  signer: Signer,
  opts: { issuedBy?: string; scope: PeerScope; via: "biometry" | "passkey"; ttlSeconds?: number },
): MeshUnlockGrant {
  const ttl = Math.min(Math.max(60, Math.round(opts.ttlSeconds ?? DEFAULT_UNLOCK_TTL_SECONDS)), MAX_UNLOCK_TTL_SECONDS);
  const issuedAt = Date.now();
  const unsigned: Omit<MeshUnlockGrant, "sig"> = {
    v: 1,
    grantId: randomBytes(16).toString("hex"),
    issuedBy: (opts.issuedBy ?? defaultDeviceName()).slice(0, 64),
    issuedBySpk: encodeSpk(signer.spk),
    scope: opts.scope,
    via: opts.via,
    issuedAt,
    expiresAt: issuedAt + ttl * 1000,
  };
  const sig = signText(signer, canonicalGrantPayload(unsigned));
  return { ...unsigned, sig };
}

export function verifyMeshUnlockGrant(
  grant: MeshUnlockGrant | null | undefined,
  trusted: readonly TrustedDevice[],
  selfSpk: string,
  revoked: readonly string[],
  now = Date.now(),
  opts: { requireRemoteUnlock?: boolean } = {},
): { ok: true; deviceName: string; remainingMs: number } | { ok: false; reason: string } {
  if (!isMeshUnlockGrant(grant)) return { ok: false, reason: "malformed unlock grant" };
  if (revoked.includes(grant.grantId)) return { ok: false, reason: "unlock grant was revoked" };
  if (grant.expiresAt <= now) return { ok: false, reason: "unlock grant expired" };
  if (grant.issuedAt > now + 60_000) return { ok: false, reason: "unlock grant timestamp is in the future" };
  if (grant.expiresAt - grant.issuedAt > MAX_UNLOCK_TTL_SECONDS * 1000) {
    return { ok: false, reason: "unlock grant exceeds maximum 1-hour lifetime" };
  }

  let matchedName: string | null = null;
  if (safeEqual(grant.issuedBySpk, selfSpk)) {
    if (opts.requireRemoteUnlock && grant.via !== "passkey") {
      return { ok: false, reason: "this device requires remote biometric or passkey unlock" };
    }
    matchedName = grant.issuedBy;
  } else {
    const peer = trusted.find((d) => safeEqual(d.spk, grant.issuedBySpk));
    if (peer) matchedName = peer.name;
  }
  if (!matchedName) {
    return { ok: false, reason: "unlock grant was not signed by this device or a trusted device" };
  }

  let spkBuf: Buffer;
  try {
    spkBuf = decodeSpk(grant.issuedBySpk);
  } catch {
    return { ok: false, reason: "invalid signing key in unlock grant" };
  }
  const { sig, ...unsigned } = grant;
  if (!verifyText(spkBuf, canonicalGrantPayload(unsigned), sig)) {
    return { ok: false, reason: "invalid Ed25519 signature on unlock grant" };
  }

  return { ok: true, deviceName: matchedName, remainingMs: grant.expiresAt - now };
}

// ------------------------------------------------------------------ global library helpers

function ensureGlobalVault(id: Opener): Vault {
  const existing = openGlobal();
  if (existing) return existing;
  const path = globalVaultPath();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const creator = id.pq
    ? { name: defaultDeviceName(), pq: id.pq, pub: id.pub, priv: id.priv, se: id.se, age: id.age }
    : { name: defaultDeviceName(), pub: id.pub, priv: id.priv, se: id.se, age: id.age };
  const v = Vault.create(path, globalVaultName(), creator);
  v.save();
  saveMeshBase(v.data);
  return v;
}

function uniqueRecipientName(vault: Vault, desired: string): string {
  const base = desired.replace(/[^A-Za-z0-9._-]/g, "-").slice(0, 40) || "device";
  const taken = new Set(Object.values(vault.data.recipients).map((r) => r.name));
  if (!taken.has(base)) return base;
  for (let i = 2; i < 100; i++) {
    const candidate = `${base}-${i}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `${base}-${randomBytes(2).toString("hex")}`;
}

function countVaultKeys(data: VaultFile): number {
  let n = 0;
  for (const env of Object.values(data.envs)) n += Object.keys(env).length;
  return n;
}

function mergeIncomingGlobalVault(id: Opener, incoming: VaultFile): {
  merged: Vault;
  addedKeys: number;
  updatedKeys: number;
  conflicts: number;
  backupPath?: string;
} {
  const local = openGlobal();
  if (!local) {
    const path = globalVaultPath();
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const v = Vault.fromData(path, incoming);
    if (!v.canRead(id)) {
      throw new ValidationError("Synced library vault does not include this device's key.");
    }
    writeOwnerFile(path, JSON.stringify(incoming, null, 2) + "\n");
    const opened = Vault.open(path);
    recordTrusted(opened.reviewView(id));
    saveMeshBase(opened.data);
    return { merged: opened, addedKeys: countVaultKeys(opened.data), updatedKeys: 0, conflicts: 0 };
  }

  if (local.data.id === incoming.id) {
    const base = loadMeshBase();
    const res = mergeVaults(base, local.data, incoming, id);
    if (res.structural || !res.data) {
      throw new ValidationError(res.structural ?? "Could not merge global library vaults.");
    }
    const beforeKeys = new Map<string, string>();
    for (const [env, entries] of Object.entries(local.data.envs)) {
      for (const [k, e] of Object.entries(entries)) beforeKeys.set(`${env}/${k}`, e.ct);
    }
    let addedKeys = 0;
    let updatedKeys = 0;
    for (const [env, entries] of Object.entries(res.data.envs)) {
      for (const [k, e] of Object.entries(entries)) {
        const prev = beforeKeys.get(`${env}/${k}`);
        if (prev === undefined) addedKeys++;
        else if (prev !== e.ct) updatedKeys++;
      }
    }
    const mergedVault = Vault.fromData(local.path, res.data);
    writeOwnerFile(local.path, JSON.stringify(mergedVault.data, null, 2) + "\n");
    const verified = Vault.open(local.path);
    recordTrusted(verified.reviewView(id));
    saveMeshBase(verified.data);
    return { merged: verified, addedKeys, updatedKeys, conflicts: res.conflicts.length };
  }

  // Different vault IDs (e.g., PC B already had its own local library before joining PC A):
  // Back up the previous encrypted vault first (0600) so zero user data can ever be lost,
  // then adopt the shared vault and copy any local keys not already present.
  const path = globalVaultPath();
  const backupPath = `${path}.before-join-${Date.now()}.bak`;
  writeOwnerFile(backupPath, JSON.stringify(local.data, null, 2) + "\n");

  const localSnap: Record<string, Record<string, string>> = {};
  for (const env of local.envNames()) {
    try {
      localSnap[env] = local.materialize(id, env);
    } catch { /* skip unreadable set */ }
  }
  writeOwnerFile(path, JSON.stringify(incoming, null, 2) + "\n");
  const adopted = Vault.open(path);
  recordTrusted(adopted.reviewView(id));
  let addedKeys = 0;
  for (const [env, entries] of Object.entries(localSnap)) {
    for (const [k, val] of Object.entries(entries)) {
      if (!adopted.data.envs[env]?.[k]) {
        adopted.set(id, env, k, val);
        addedKeys++;
      }
    }
  }
  if (addedKeys > 0) adopted.save();
  saveMeshBase(adopted.data);
  return { merged: adopted, addedKeys, updatedKeys: 0, conflicts: 0, backupPath };
}

// ------------------------------------------------------------------ HTTP client helper

async function meshFetchJson<T>(
  peerUrl: string,
  method: "GET" | "POST",
  path: string,
  opts: { body?: unknown; signer?: Signer; timeoutMs?: number } = {},
): Promise<{ status: number; data: T }> {
  const { url: origin } = assertPrivatePeerUrl(peerUrl);
  const bodyStr = opts.body === undefined ? "" : JSON.stringify(opts.body);
  const sigHeaders = opts.signer ? signMeshRequest(opts.signer, method, path, bodyStr) : {};
  const controller = new AbortController();
  const timeoutMs = Math.min(Math.max(500, opts.timeoutMs ?? 8000), 120_000);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: {
        ...(bodyStr ? { "content-type": "application/json" } : {}),
        ...sigHeaders,
      },
      ...(bodyStr ? { body: bodyStr } : {}),
      signal: controller.signal,
    });
    const text = await res.text();
    let parsed: unknown = {};
    try {
      parsed = text ? parseJson(text) : {};
    } catch {
      parsed = { error: text.slice(0, 200) };
    }
    return { status: res.status, data: parsed as T };
  } finally {
    clearTimeout(timer);
  }
}

// ------------------------------------------------------------------ DeviceMeshServer

export interface MeshPairingSession {
  active: true;
  secret: string;
  computerCode: string;
  computerCommand: string;
  phoneUrl: string;
  phoneQrDataUri: string;
  phoneToken: string;
  phoneNeedsHttps: boolean;
  expiresAt: number;
}

export interface DeviceMeshServerOptions {
  port?: number;
  host?: string;
  name?: string;
  noTls?: boolean;
  /** Allow LAN Wi-Fi binding even when Tailscale is up. Default false (Tailnet-only when Tailscale is running). */
  allowLan?: boolean;
  tls?: { cert: string; key: string };
  /** Test/CLI seam for approving a join request on the host. */
  onApproveJoin?: (info: { name: string; ip: string; scope: NetworkScope; pk: string; spk: string; safetyCode: string }) => Promise<boolean>;
  /** Handler for incoming live approval requests from a trusted peer. */
  onPeerApprove?: (req: MeshPeerApprovalRequest, from: TrustedDevice) => Promise<MeshPeerApprovalOutcome>;
  /** Seam for testing Tailscale whois StableID verification. */
  whoisLookup?: (addr: string) => Promise<TailnetCaller | null>;
  onEvent?: (ev: { kind: string; detail: string; device?: string }) => void;
}

interface ActivePairing {
  secret: string;
  expiresAt: number;
  failedAttempts: number;
  phoneToken: string;
  phoneUrl: string;
  phoneQrDataUri: string;
  phoneNeedsHttps: boolean;
  computerCode: string;
  computerCommand: string;
}

const SEC_HEADERS: Record<string, string> = {
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const s = JSON.stringify(body);
  res.writeHead(status, { ...SEC_HEADERS, "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(s) });
  res.end(s);
}

function readHttpBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("body too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export class DeviceMeshServer {
  readonly server: Server;
  readonly hub: WebAuthnHub;
  readonly tlsActive: boolean;
  readonly tailnetOnly: boolean;
  readonly scope: PeerScope;
  readonly name: string;
  private _url = "";
  private _port = 0;
  private pairing: ActivePairing | null = null;
  private joiningInProgress = false;
  private inflightApprovals = 0;
  private readonly seenNonces = new Map<string, number>();
  private readonly whoisCached: (addr: string) => Promise<TailnetCaller | null>;
  private readonly opts: DeviceMeshServerOptions;

  constructor(opts: DeviceMeshServerOptions = {}) {
    this.opts = opts;
    this.name = opts.name ?? defaultDeviceName();
    this.whoisCached = cachedWhois(opts.whoisLookup);

    const net = detectNetworkInfo();
    let tls = opts.tls;
    if (!tls && !opts.noTls && net.tailnetDns) {
      const cert = tailnetCert(net.tailnetDns, join(hushHome(), "certs"));
      if ("cert" in cert) tls = cert;
    }
    this.tlsActive = Boolean(tls);
    this.scope = net.tailnetDns || net.tailnetIp ? "tailnet" : "lan";
    this.tailnetOnly = Boolean(net.tailnetIp && !opts.allowLan && !opts.host);

    const rpId = net.tailnetDns ?? "localhost";
    const initialOrigin = `${this.tlsActive ? "https" : "http"}://${rpId}:${opts.port ?? DEFAULT_MESH_PORT}`;
    this.hub = new WebAuthnHub({
      rpId,
      origin: initialOrigin,
      onEvent: (ev) => this.opts.onEvent?.({ kind: `passkey.${ev.kind}`, detail: ev.detail, device: ev.device }),
    });

    const handler = async (req: IncomingMessage, res: ServerResponse) => {
      try {
        await this.handleRequest(req, res);
      } catch (e) {
        sendJson(res, 500, { error: (e as Error).message });
      }
    };
    this.server = tls ? createTlsServer({ cert: tls.cert, key: tls.key }, handler) : createServer(handler);
  }

  get url(): string {
    return this._url;
  }

  get port(): number {
    return this._port;
  }

  async listen(): Promise<string> {
    const net = detectNetworkInfo();
    // Tailnet-first strict binding: when Tailscale is up (and --allow-lan wasn't requested),
    // bind ONLY to the WireGuard Tailnet IP so coffee-shop Wi-Fi cannot even reach this port.
    const host =
      this.opts.host ??
      (this.tailnetOnly && net.tailnetIp
        ? net.tailnetIp
        : net.lanIp && !net.tailnetIp
          ? net.lanIp
          : "0.0.0.0");
    const port = this.opts.port ?? DEFAULT_MESH_PORT;
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(port, host, () => {
        this.server.removeListener("error", reject);
        resolve();
      });
    });
    const addr = this.server.address();
    this._port = typeof addr === "object" && addr ? addr.port : port;
    const scheme = this.tlsActive ? "https" : "http";
    let advertisedHost: string;
    if (this.opts.host && this.opts.host !== "0.0.0.0" && this.opts.host !== "::") {
      advertisedHost = this.opts.host;
    } else if (this.tlsActive && net.tailnetDns) {
      advertisedHost = net.tailnetDns;
    } else if (net.tailnetIp) {
      advertisedHost = net.tailnetIp;
    } else if (net.lanIp) {
      advertisedHost = net.lanIp;
    } else {
      advertisedHost = "127.0.0.1";
    }
    this._url = `${scheme}://${advertisedHost}:${this._port}`;

    const webAuthnHost = this.tlsActive && net.tailnetDns ? net.tailnetDns : "localhost";
    const webAuthnOrigin = `${this.tlsActive ? "https" : "http"}://${webAuthnHost}:${this._port}`;
    (this.hub as unknown as { origin: string; rpId: string }).origin = webAuthnOrigin;
    (this.hub as unknown as { origin: string; rpId: string }).rpId = webAuthnHost;
    setActiveWebAuthnHub(this.hub);

    const st = loadMeshState();
    saveMeshState({ ...st, serverUrl: this._url, serverPid: process.pid });
    return this._url;
  }

  startPairing(opts: { ttlMs?: number } = {}): MeshPairingSession {
    if (!this._url) throw new ValidationError("Mesh server is not listening yet.");
    const id = requireIdentity();
    const signer = meshSigner(id);
    const xpk = encodePub(meshTransportKey(id).pub);
    const ttlMs = Math.min(Math.max(30_000, opts.ttlMs ?? 300_000), 900_000);
    const secret = randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + ttlMs;
    const computerCode = encodePairingCode({
      u: this._url,
      s: secret,
      k: encodeSpk(signer.spk),
      x: xpk,
      n: this.name,
      sc: this.scope,
    });
    const computerCommand = `hush devices join ${computerCode}`;

    const phone = this.hub.createPairing({ defaultName: `${this.name}-phone`, ttlMs });
    const phoneNeedsHttps = !this.tlsActive;
    const phoneQrDataUri = qrToSvgDataUri(phone.url);

    this.pairing = {
      secret,
      expiresAt,
      failedAttempts: 0,
      phoneToken: phone.token,
      phoneUrl: phone.url,
      phoneQrDataUri,
      phoneNeedsHttps,
      computerCode,
      computerCommand,
    };
    return { active: true, ...this.pairing };
  }

  currentPairing(): MeshPairingSession | null {
    if (!this.pairing) return null;
    if (this.pairing.expiresAt <= Date.now()) {
      this.pairing = null;
      return null;
    }
    return { active: true, ...this.pairing };
  }

  stopPairing(): void {
    this.pairing = null;
  }

  async close(): Promise<void> {
    this.pairing = null;
    this.hub.close();
    setActiveWebAuthnHub(null);
    const st = loadMeshState();
    if (st.serverPid === process.pid) {
      const { serverPid: _p, serverUrl: _u, ...rest } = st;
      saveMeshState(rest);
    }
    const srv = this.server as Server & { closeAllConnections?: () => void };
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const remoteIp = req.socket.remoteAddress ?? "";
    const cleanIp = stripMappedIp(remoteIp);
    const ipScope = classifyRemoteIp(remoteIp);
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;

    // Reject public Internet and cloud metadata callers for ALL endpoints.
    if (!ipScope) {
      sendJson(res, 403, { error: "trusted devices only accept connections from your local network (LAN) or Tailnet" });
      return;
    }
    // In Tailnet-only mode, refuse plain LAN Wi-Fi callers (loopback remains allowed for local self/tests).
    if (this.tailnetOnly && ipScope === "lan") {
      sendJson(res, 403, { error: "this device is in Tailnet-only mode — LAN connections are refused" });
      return;
    }

    // Serve WebAuthn passkey pairing & approval PWA on /approve*
    if (pathname === "/approve" || pathname.startsWith("/approve/")) {
      const handled = await this.hub.handleHttp(req, res);
      if (handled) return;
    }

    if (!pathname.startsWith("/mesh/")) {
      if (pathname === "/") {
        res.writeHead(302, { ...SEC_HEADERS, location: "/approve" });
        res.end();
        return;
      }
      sendJson(res, 404, { error: "not found" });
      return;
    }

    // Never allow browser cross-origin or DNS-rebinding calls onto /mesh/* endpoints!
    if (req.headers.origin) {
      sendJson(res, 403, { error: "browser Origin requests are refused on /mesh/* endpoints" });
      return;
    }

    const bodyText = req.method === "POST" ? await readHttpBody(req) : "";
    const id = requireIdentity();
    const signer = meshSigner(id);
    const myX = meshTransportKey(id);
    const selfSpk = encodeSpk(signer.spk);
    const selfXpk = encodePub(myX.pub);

    // -------------------------------------------------------- POST /mesh/join
    if (req.method === "POST" && pathname === "/mesh/join") {
      if (!this.pairing || this.pairing.expiresAt <= Date.now()) {
        this.pairing = null;
        sendJson(res, 403, { error: "no active pairing session on this device — click Add device first" });
        return;
      }
      if (this.joiningInProgress) {
        sendJson(res, 409, { error: "another join request is already waiting for approval on this device" });
        return;
      }
      let payload: Record<string, unknown>;
      try {
        payload = parseJson(bodyText) as Record<string, unknown>;
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      const joinNonce = typeof payload.joinNonce === "string" ? payload.joinNonce : "";
      const name = typeof payload.name === "string" ? payload.name.trim().slice(0, 64) : "";
      const spk = typeof payload.spk === "string" ? payload.spk : "";
      const xpk = typeof payload.xpk === "string" ? payload.xpk : "";
      const pk = typeof payload.pk === "string" ? payload.pk : "";
      const joinUrl = typeof payload.url === "string" ? payload.url.trim() : "";
      const hmac = typeof payload.hmac === "string" ? payload.hmac : "";
      const popSig = typeof payload.popSig === "string" ? payload.popSig : "";

      if (!name || !spk || !xpk || !pk || !hmac || !popSig || joinNonce.length < 16) {
        sendJson(res, 400, { error: "incomplete pairing payload" });
        return;
      }
      let joinerSpkBuf: Buffer;
      try {
        joinerSpkBuf = decodeSpk(spk);
        decodePub(xpk);
        if (joinUrl) assertPrivatePeerUrl(joinUrl);
      } catch (e) {
        sendJson(res, 400, { error: (e as Error).message });
        return;
      }

      // 1. Verify Ed25519 Proof-of-Possession so nobody can register someone else's public key.
      if (!verifyText(joinerSpkBuf, joinPopPayload({ hostSpk: selfSpk, spk, xpk, pk, joinNonce }), popSig)) {
        this.recordPairingFailure();
        sendJson(res, 403, { error: "device proof-of-possession signature failed" });
        return;
      }

      // 2. Zero-knowledge verification of the pairing secret via HMAC-SHA256 (secret never crossed the wire!).
      const expectedMac = joinRequestMac(this.pairing.secret, {
        hostSpk: selfSpk,
        spk,
        xpk,
        pk,
        name,
        url: joinUrl,
        joinNonce,
      });
      if (!safeEqual(hmac, expectedMac)) {
        this.recordPairingFailure();
        sendJson(res, 403, { error: "pairing integrity check (HMAC) failed" });
        return;
      }

      const activeSecret = this.pairing.secret;
      const safetyCode = pairingSafetyCode(selfSpk, spk, activeSecret);

      // Atomic mutex prevents concurrent join requests racing the human approval dialog.
      this.joiningInProgress = true;
      let approved = false;
      try {
        approved = this.opts.onApproveJoin
          ? await this.opts.onApproveJoin({ name, ip: cleanIp, scope: ipScope, pk, spk, safetyCode })
          : await this.approveJoinDefault(name, cleanIp, ipScope, pk, safetyCode);
      } finally {
        this.joiningInProgress = false;
      }
      if (!approved) {
        sendJson(res, 403, { error: `join request from "${name}" was denied on ${this.name}` });
        return;
      }

      // Single-use pairing secret consumed upon approval.
      this.pairing = null;

      // Pin Tailscale immutable StableID & login when joining over Tailnet.
      let tsCaller: TailnetCaller | null = null;
      if (ipScope === "tailnet") {
        tsCaller = await this.whoisCached(cleanIp).catch(() => null);
      }

      const vault = ensureGlobalVault(id);
      const existingRec = Object.values(vault.data.recipients).find((r) => r.pk === pk);
      const recipientName = existingRec ? existingRec.name : uniqueRecipientName(vault, name);
      if (!existingRec) {
        vault.addRecipient(id, recipientName, pk, "admin", { spk });
        vault.save();
      }
      saveMeshBase(vault.data);

      const peerScope: PeerScope = ipScope === "tailnet" ? "tailnet" : "lan";
      const now = new Date().toISOString();
      const saved = saveTrustedDevice({
        id: meshDeviceId(spk),
        name,
        spk,
        xpk,
        pk,
        url: joinUrl,
        scope: peerScope,
        pairedAt: now,
        lastSeen: now,
        lastSync: now,
        vaultRecipient: recipientName,
        ...(tsCaller?.id ? { tailnetStableId: tsCaller.id } : {}),
        ...(tsCaller?.login ? { tailnetLogin: tsCaller.login } : {}),
      });

      const vaultJson = JSON.stringify(vault.data);
      const vaultBox = sealMeshEnvelope(vaultJson, xpk, `join-vault:${joinNonce}`);
      const hostPk = preferredVaultPubKey(id);
      const vaultHash = sha256Hex(vaultJson);
      const respMac = joinResponseMac(activeSecret, {
        hostSpk: selfSpk,
        hostXpk: selfXpk,
        hostPk,
        hostName: this.name,
        vaultHash,
        joinNonce,
      });
      const respSig = signText(
        signer,
        `hush/mesh-join-res/v2\n${selfSpk}\n${selfXpk}\n${hostPk}\n${this.name}\n${vaultHash}\n${joinNonce}`,
      );

      const st = loadMeshState();
      const grantCheck = st.grant
        ? verifyMeshUnlockGrant(st.grant, loadTrustedDevices(), selfSpk, st.revoked, Date.now(), {
            requireRemoteUnlock: st.requireRemoteUnlock,
          })
        : null;

      this.opts.onEvent?.({ kind: "joined", device: saved.name, detail: `paired from ${cleanIp} (code ${safetyCode})` });
      sendJson(res, 200, {
        hostName: this.name,
        hostSpk: selfSpk,
        hostXpk: selfXpk,
        hostPk,
        hostUrl: this._url,
        scope: this.scope,
        vaultName: globalVaultName(),
        vaultBox,
        safetyCode,
        hmac: respMac,
        sig: respSig,
        ...(grantCheck?.ok ? { grant: st.grant } : {}),
      });
      return;
    }

    // All remaining /mesh/* endpoints require a valid Ed25519 signature from a listed trusted device!
    const trusted = loadTrustedDevices();
    const auth = verifyMeshRequest(req.headers, req.method ?? "GET", pathname, bodyText, trusted, selfSpk, this.seenNonces);
    if (!auth.ok) {
      sendJson(res, 403, { error: auth.reason });
      return;
    }
    if (auth.device !== "self") {
      if (auth.device.scope === "tailnet" && ipScope === "lan") {
        sendJson(res, 403, { error: `device "${auth.device.name}" is scoped to Tailnet only` });
        return;
      }
      // Verify pinned Tailscale StableID when talking over Tailnet (prevents IP-reassignment spoofing).
      if (ipScope === "tailnet" && auth.device.tailnetStableId) {
        const caller = await this.whoisCached(cleanIp).catch(() => null);
        if (!caller || caller.id !== auth.device.tailnetStableId) {
          sendJson(res, 403, { error: `Tailnet node identity did not match pinned StableID for "${auth.device.name}"` });
          return;
        }
      }
      saveTrustedDevice({ ...auth.device, lastSeen: new Date().toISOString() });
    }

    const peerXpk = auth.device === "self" ? selfXpk : auth.device.xpk;

    // -------------------------------------------------------- GET /mesh/ping
    if (req.method === "GET" && pathname === "/mesh/ping") {
      const st = loadMeshState();
      const valid = st.grant
        ? verifyMeshUnlockGrant(st.grant, trusted, selfSpk, st.revoked, Date.now(), {
            requireRemoteUnlock: st.requireRemoteUnlock,
          }).ok
        : false;
      sendJson(res, 200, { ok: true, name: this.name, spk: selfSpk, xpk: selfXpk, scope: this.scope, unlocked: valid });
      return;
    }

    // -------------------------------------------------------- GET /mesh/vault
    if (req.method === "GET" && pathname === "/mesh/vault") {
      const vault = ensureGlobalVault(id);
      const vaultJson = JSON.stringify(vault.data);
      if (peerXpk) {
        const box = sealMeshEnvelope(vaultJson, peerXpk, `vault-get:${auth.device === "self" ? selfSpk : auth.device.spk}`);
        sendJson(res, 200, { vaultName: globalVaultName(), box });
      } else {
        sendJson(res, 200, { vaultName: globalVaultName(), vaultJson });
      }
      return;
    }

    // -------------------------------------------------------- POST /mesh/vault
    if (req.method === "POST" && pathname === "/mesh/vault") {
      let payload: { vaultJson?: unknown; box?: unknown };
      try {
        payload = parseJson(bodyText) as { vaultJson?: unknown; box?: unknown };
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      let rawVaultJson: string;
      if (isMeshBox(payload.box)) {
        try {
          rawVaultJson = openMeshEnvelope(payload.box, myX, `vault-post:${selfSpk}`);
        } catch (e) {
          sendJson(res, 403, { error: `failed to decrypt mesh envelope: ${(e as Error).message}` });
          return;
        }
      } else if (typeof payload.vaultJson === "string") {
        rawVaultJson = payload.vaultJson;
      } else {
        sendJson(res, 400, { error: "expected encrypted box or vaultJson" });
        return;
      }
      let incoming: VaultFile;
      try {
        incoming = parseJson(rawVaultJson) as VaultFile;
      } catch {
        sendJson(res, 400, { error: "vaultJson is not valid JSON" });
        return;
      }
      const resMerge = mergeIncomingGlobalVault(id, incoming);
      if (auth.device !== "self") {
        saveTrustedDevice({ ...auth.device, lastSeen: new Date().toISOString(), lastSync: new Date().toISOString() });
      }
      const outJson = JSON.stringify(resMerge.merged.data);
      sendJson(res, 200, {
        vaultName: globalVaultName(),
        ...(peerXpk
          ? { box: sealMeshEnvelope(outJson, peerXpk, `vault-post-res:${auth.device === "self" ? selfSpk : auth.device.spk}`) }
          : { vaultJson: outJson }),
        addedKeys: resMerge.addedKeys,
        updatedKeys: resMerge.updatedKeys,
        conflicts: resMerge.conflicts,
      });
      return;
    }

    // -------------------------------------------------------- GET /mesh/unlock
    if (req.method === "GET" && pathname === "/mesh/unlock") {
      const st = loadMeshState();
      const check = st.grant
        ? verifyMeshUnlockGrant(st.grant, trusted, selfSpk, st.revoked, Date.now(), {
            requireRemoteUnlock: st.requireRemoteUnlock,
          })
        : null;
      sendJson(res, 200, {
        grant: check?.ok ? st.grant : null,
        revoked: st.revoked,
      });
      return;
    }

    // -------------------------------------------------------- POST /mesh/unlock
    if (req.method === "POST" && pathname === "/mesh/unlock") {
      let payload: { grant?: unknown };
      try {
        payload = parseJson(bodyText) as { grant?: unknown };
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      const grant = payload.grant as MeshUnlockGrant;
      // Strict sender-issuer binding: a peer may only push its own signed unlock grant, never relay another device's.
      const senderSpk = auth.device === "self" ? selfSpk : auth.device.spk;
      if (!isMeshUnlockGrant(grant) || !safeEqual(grant.issuedBySpk, senderSpk)) {
        sendJson(res, 403, { error: "unlock grant issuer must match the authenticated peer" });
        return;
      }
      if (auth.device !== "self" && auth.device.scope === "tailnet" && grant.scope !== "tailnet") {
        sendJson(res, 403, { error: "tailnet peer cannot push a LAN-scoped unlock grant" });
        return;
      }
      const st = loadMeshState();
      const check = verifyMeshUnlockGrant(grant, trusted, selfSpk, st.revoked, Date.now(), {
        requireRemoteUnlock: st.requireRemoteUnlock,
      });
      if (!check.ok) {
        sendJson(res, 403, { error: check.reason });
        return;
      }
      saveMeshState({ ...st, grant });
      this.opts.onEvent?.({ kind: "unlocked", device: check.deviceName, detail: `unlocked for ${Math.ceil(check.remainingMs / 60_000)}m` });
      sendJson(res, 200, { ok: true, deviceName: check.deviceName, remainingMs: check.remainingMs });
      return;
    }

    // -------------------------------------------------------- POST /mesh/lock
    if (req.method === "POST" && pathname === "/mesh/lock") {
      let payload: { grantId?: unknown };
      try {
        payload = bodyText ? (parseJson(bodyText) as { grantId?: unknown }) : {};
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      const st = loadMeshState();
      const ids = new Set(st.revoked);
      if (typeof payload.grantId === "string" && payload.grantId) ids.add(payload.grantId);
      if (st.grant?.grantId) ids.add(st.grant.grantId);
      const { grant: _drop, ...rest } = st;
      saveMeshState({ ...rest, revoked: [...ids] });
      this.opts.onEvent?.({ kind: "locked", device: auth.device === "self" ? this.name : auth.device.name, detail: "locked all devices" });
      sendJson(res, 200, { ok: true });
      return;
    }

    // -------------------------------------------------------- POST /mesh/approve
    if (req.method === "POST" && pathname === "/mesh/approve") {
      if (auth.device === "self") {
        sendJson(res, 400, { error: "cannot forward approval to self" });
        return;
      }
      if (this.inflightApprovals >= MAX_CONCURRENT_APPROVALS) {
        sendJson(res, 429, { error: "too many concurrent approval prompts on this device" });
        return;
      }
      let rawPayload: { box?: unknown } & Partial<MeshPeerApprovalRequest>;
      try {
        rawPayload = parseJson(bodyText) as { box?: unknown } & Partial<MeshPeerApprovalRequest>;
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      let payload: Partial<MeshPeerApprovalRequest>;
      if (isMeshBox(rawPayload.box)) {
        try {
          payload = parseJson(openMeshEnvelope(rawPayload.box, myX, `approve-req:${selfSpk}`)) as Partial<MeshPeerApprovalRequest>;
        } catch (e) {
          sendJson(res, 403, { error: `failed to decrypt approval envelope: ${(e as Error).message}` });
          return;
        }
      } else {
        payload = rawPayload;
      }

      if (typeof payload.action !== "string" || typeof payload.summary !== "string" || typeof payload.code !== "string") {
        sendJson(res, 400, { error: "missing approval fields" });
        return;
      }
      const reqObj: MeshPeerApprovalRequest = {
        action: payload.action,
        summary: payload.summary,
        detail: Array.isArray(payload.detail) ? payload.detail.map(String) : [],
        code: payload.code,
        ttlSeconds: typeof payload.ttlSeconds === "number" ? payload.ttlSeconds : null,
        biometry: Boolean(payload.biometry),
      };
      this.inflightApprovals++;
      let outcome: MeshPeerApprovalOutcome;
      try {
        if (this.opts.onPeerApprove) {
          outcome = await this.opts.onPeerApprove(reqObj, auth.device);
        } else {
          const { requestApproval } = await import("./approval.ts");
          const ap = await requestApproval(hushHome(), {
            action: reqObj.action,
            summary: `${reqObj.summary} (from ${auth.device.name})`,
            detail: [`From device:  ${auth.device.name}`, ...reqObj.detail],
            scope: `mesh:${auth.device.id}:${reqObj.action}`,
            ttlSeconds: reqObj.ttlSeconds ?? DEFAULT_UNLOCK_TTL_SECONDS,
            sessionGrant: reqObj.ttlSeconds !== null,
            biometry: reqObj.biometry ? "required" : "preferred",
            code: reqObj.code,
            noRelay: true,
            noCache: true,
          });
          outcome = {
            decision: ap.decision,
            via: ap.via === "biometry" || ap.via === "dialog" ? ap.via : "none",
            device: this.name,
            ...(ap.note ? { note: ap.note } : {}),
          };
        }
      } finally {
        this.inflightApprovals--;
      }
      const reqHash = sha256Hex(canonicalJson(reqObj));
      const answerSig = signText(
        signer,
        `hush/mesh-approve-res/v1\n${reqHash}\n${outcome.decision}\n${outcome.via}\n${this.name}`,
      );
      const answerObj = { ...outcome, device: this.name, spk: selfSpk, sig: answerSig };
      if (peerXpk) {
        sendJson(res, 200, { box: sealMeshEnvelope(JSON.stringify(answerObj), peerXpk, `approve-res:${auth.device.spk}`) });
      } else {
        sendJson(res, 200, answerObj);
      }
      return;
    }

    sendJson(res, 404, { error: "not found" });
  }

  private recordPairingFailure(): void {
    if (!this.pairing) return;
    this.pairing.failedAttempts++;
    if (this.pairing.failedAttempts >= MAX_PAIRING_FAILURES) {
      this.pairing = null;
      this.opts.onEvent?.({ kind: "pairing.locked", detail: "pairing closed after too many failed attempts" });
    }
  }

  private async approveJoinDefault(
    name: string,
    ip: string,
    scope: NetworkScope,
    pk: string,
    safetyCode: string,
  ): Promise<boolean> {
    const { requestApproval } = await import("./approval.ts");
    const ap = await requestApproval(hushHome(), {
      action: "add",
      summary: `Add "${name}" to your trusted devices and share your global library?`,
      detail: [
        `Safety code:  ${safetyCode}`,
        `Device:  ${name}`,
        `Network:  ${ip} (${scope})`,
        `Key:  ${pk.slice(0, 28)}…`,
      ],
      scope: `mesh:join:${name}:${pk.slice(0, 20)}`,
      ttlSeconds: 0,
      timeoutMs: 120_000,
      biometry: biometryStatus().available ? "preferred" : "off",
      sessionGrant: false,
      noRelay: true,
      noCache: true,
    });
    return ap.decision === "once" || ap.decision === "session";
  }
}

// ------------------------------------------------------------------ client operations

/** Join another computer's trusted devices mesh using a `hushdev1:...` pairing code. */
export async function joinDeviceMesh(
  pairingCode: string,
  opts: { name?: string; localUrl?: string } = {},
): Promise<{
  hostName: string;
  hostUrl: string;
  scope: PeerScope;
  device: TrustedDevice;
  addedKeys: number;
  unlocked: boolean;
  safetyCode: string;
  backupPath?: string;
}> {
  const parsed = decodePairingCode(pairingCode);
  const id = requireIdentity();
  const signer = meshSigner(id);
  const myX = meshTransportKey(id);
  const mySpk = encodeSpk(signer.spk);
  const myXpk = encodePub(myX.pub);
  const myPk = preferredVaultPubKey(id);
  const myName = (opts.name ?? defaultDeviceName()).trim().slice(0, 64);
  const myUrl = opts.localUrl ? assertPrivatePeerUrl(opts.localUrl).url : (loadMeshState().serverUrl ?? "");
  const joinNonce = randomBytes(16).toString("base64url");
  const expectedSafetyCode = pairingSafetyCode(parsed.k, mySpk, parsed.s);

  // Zero-knowledge proof of pairing secret + Ed25519 Proof-of-Possession: secret NEVER leaves this device!
  const hmac = joinRequestMac(parsed.s, {
    hostSpk: parsed.k,
    spk: mySpk,
    xpk: myXpk,
    pk: myPk,
    name: myName,
    url: myUrl,
    joinNonce,
  });
  const popSig = signText(signer, joinPopPayload({ hostSpk: parsed.k, spk: mySpk, xpk: myXpk, pk: myPk, joinNonce }));

  const { status, data } = await meshFetchJson<{
    error?: string;
    hostName?: string;
    hostSpk?: string;
    hostXpk?: string;
    hostPk?: string;
    hostUrl?: string;
    scope?: PeerScope;
    vaultBox?: MeshBox;
    vaultJson?: string;
    safetyCode?: string;
    hmac?: string;
    sig?: string;
    grant?: MeshUnlockGrant;
  }>(parsed.u, "POST", "/mesh/join", {
    body: { joinNonce, name: myName, spk: mySpk, xpk: myXpk, pk: myPk, url: myUrl, hmac, popSig },
    timeoutMs: 125_000,
  });

  if (status !== 200 || !data.hostSpk || !data.hostPk || !data.hmac || !data.sig || (!data.vaultBox && !data.vaultJson)) {
    throw new ValidationError(data.error ?? `Could not join device mesh (HTTP ${status}).`);
  }
  if (!safeEqual(data.hostSpk, parsed.k)) {
    throw new ValidationError("Host signing key did not match the pairing code — possible MITM.");
  }
  const hostXpk = data.hostXpk ?? parsed.x ?? "";
  if (parsed.x && hostXpk && !safeEqual(hostXpk, parsed.x)) {
    throw new ValidationError("Host transport key did not match the pairing code — possible MITM.");
  }
  if (hostXpk) decodePub(hostXpk);

  const vaultJson = data.vaultBox ? openMeshEnvelope(data.vaultBox, myX, `join-vault:${joinNonce}`) : data.vaultJson!;
  const vaultHash = sha256Hex(vaultJson);
  const hostName = (data.hostName ?? parsed.n).slice(0, 64);
  const expectedRespMac = joinResponseMac(parsed.s, {
    hostSpk: data.hostSpk,
    hostXpk,
    hostPk: data.hostPk,
    hostName,
    vaultHash,
    joinNonce,
  });
  if (!safeEqual(data.hmac, expectedRespMac)) {
    throw new ValidationError("Host response HMAC did not match the pairing secret.");
  }
  const sigPayload = `hush/mesh-join-res/v2\n${data.hostSpk}\n${hostXpk}\n${data.hostPk}\n${hostName}\n${vaultHash}\n${joinNonce}`;
  if (!verifyText(decodeSpk(data.hostSpk), sigPayload, data.sig)) {
    throw new ValidationError("Host Ed25519 signature verification failed.");
  }

  const incomingVault = parseJson(vaultJson) as VaultFile;
  const hostUrl = data.hostUrl ? assertPrivatePeerUrl(data.hostUrl).url : parsed.u;
  const now = new Date().toISOString();
  const device = saveTrustedDevice({
    id: meshDeviceId(data.hostSpk),
    name: hostName,
    spk: data.hostSpk,
    ...(hostXpk ? { xpk: hostXpk } : {}),
    pk: data.hostPk,
    url: hostUrl,
    scope: data.scope === "tailnet" ? "tailnet" : parsed.sc,
    pairedAt: now,
    lastSeen: now,
    lastSync: now,
    vaultRecipient: Object.values(incomingVault.recipients).find((r) => r.pk === data.hostPk)?.name,
  });

  const merged = mergeIncomingGlobalVault(id, incomingVault);

  if (merged.addedKeys > 0 && merged.merged.data.id === incomingVault.id) {
    const pushBody = hostXpk
      ? { box: sealMeshEnvelope(JSON.stringify(merged.merged.data), hostXpk, `vault-post:${data.hostSpk}`) }
      : { vaultJson: JSON.stringify(merged.merged.data) };
    await meshFetchJson(hostUrl, "POST", "/mesh/vault", {
      signer,
      body: pushBody,
      timeoutMs: 8000,
    }).catch(() => {});
  }

  let unlocked = false;
  if (data.grant) {
    const st = loadMeshState();
    const check = verifyMeshUnlockGrant(data.grant, loadTrustedDevices(), mySpk, st.revoked, Date.now(), {
      requireRemoteUnlock: st.requireRemoteUnlock,
    });
    if (check.ok) {
      saveMeshState({ ...st, grant: data.grant });
      unlocked = true;
    }
  }

  return {
    hostName,
    hostUrl,
    scope: device.scope,
    device,
    addedKeys: merged.addedKeys,
    unlocked,
    safetyCode: expectedSafetyCode,
    ...(merged.backupPath ? { backupPath: merged.backupPath } : {}),
  };
}

const syncQueues = new Map<string, Promise<unknown>>();

async function runSyncWithDevices(opts: { device?: string; timeoutMs?: number }): Promise<MeshSyncSummary> {
  const id = requireIdentity();
  const signer = meshSigner(id);
  const myX = meshTransportKey(id);
  const mySpk = encodeSpk(signer.spk);
  const all = loadTrustedDevices();
  const targets = opts.device
    ? all.filter((d) => d.id === opts.device || d.name.toLowerCase() === opts.device!.toLowerCase())
    : all;
  const timeoutMs = opts.timeoutMs ?? 5000;

  const summary: MeshSyncSummary = { synced: [], skipped: [], addedKeys: 0, updatedKeys: 0, conflicts: 0, errors: [] };

  for (const peer of targets) {
    if (!peer.url) {
      summary.skipped.push(peer.name);
      continue;
    }
    try {
      // Snapshot mesh-base before the network GET; if another process advances
      // mesh-base while GET is in flight, re-fetch once so 3-way merge never
      // treats a stale peer snapshot as a deletion of a newly added key.
      let baseBefore = meshBaseHash();
      let got = await meshFetchJson<{ vaultJson?: string; box?: MeshBox; error?: string }>(peer.url, "GET", "/mesh/vault", {
        signer,
        timeoutMs,
      });
      if (got.status === 200 && meshBaseHash() !== baseBefore) {
        baseBefore = meshBaseHash();
        got = await meshFetchJson<{ vaultJson?: string; box?: MeshBox; error?: string }>(peer.url, "GET", "/mesh/vault", {
          signer,
          timeoutMs,
        });
      }
      if (got.status !== 200 || (!got.data.box && !got.data.vaultJson)) {
        summary.errors.push({ device: peer.name, error: got.data.error ?? `HTTP ${got.status}` });
        continue;
      }
      const rawJson = got.data.box ? openMeshEnvelope(got.data.box, myX, `vault-get:${mySpk}`) : got.data.vaultJson!;
      const incoming = parseJson(rawJson) as VaultFile;
      const localMerge = mergeIncomingGlobalVault(id, incoming);
      summary.addedKeys += localMerge.addedKeys;
      summary.updatedKeys += localMerge.updatedKeys;
      summary.conflicts += localMerge.conflicts;

      const mergedStr = JSON.stringify(localMerge.merged.data);
      const pushBody = peer.xpk
        ? { box: sealMeshEnvelope(mergedStr, peer.xpk, `vault-post:${peer.spk}`) }
        : { vaultJson: mergedStr };
      const pushed = await meshFetchJson<{ error?: string }>(peer.url, "POST", "/mesh/vault", {
        signer,
        body: pushBody,
        timeoutMs,
      });
      if (pushed.status !== 200) {
        summary.errors.push({ device: peer.name, error: pushed.data.error ?? `push HTTP ${pushed.status}` });
        continue;
      }

      const now = new Date().toISOString();
      saveTrustedDevice({ ...peer, lastSeen: now, lastSync: now });
      summary.synced.push(peer.name);
    } catch (e) {
      summary.errors.push({ device: peer.name, error: (e as Error).message });
    }
  }
  return summary;
}

/** Sync the encrypted global library vault bidirectionally across all reachable trusted computers. */
export function syncWithDevices(opts: { device?: string; timeoutMs?: number } = {}): Promise<MeshSyncSummary> {
  const home = hushHome();
  const prev = syncQueues.get(home) ?? Promise.resolve();
  const next = prev.catch(() => {}).then(() => runSyncWithDevices(opts));
  syncQueues.set(home, next);
  void next.finally(() => {
    if (syncQueues.get(home) === next) syncQueues.delete(home);
  });
  return next;
}

/**
 * Opportunistic background peer-to-peer sync after editing the global library vault.
 * Strictly non-blocking, short 2s timeout, serialized with explicit syncs, never throws if peers are offline.
 */
export function triggerBackgroundMeshSync(): Promise<void> {
  const peers = loadTrustedDevices().filter((d) => Boolean(d.url));
  if (!peers.length) return Promise.resolve();
  return syncWithDevices({ timeoutMs: 2000 }).then(() => {}, () => {});
}

/**
 * Perform fresh biometric authentication on this device (or a paired WebAuthn phone),
 * mint a bounded signed MeshUnlockGrant, store it locally, and broadcast to trusted peers.
 */
export async function unlockMeshDevices(opts: {
  ttlSeconds?: number;
  deviceName?: string;
  authenticateFn?: (reason: string, timeoutMs: number) => Promise<BiometryResult>;
  webAuthnFn?: (ttlSeconds: number) => Promise<{ ok: boolean; device?: string; reason?: string }>;
} = {}): Promise<
  | { ok: true; grant: MeshUnlockGrant; notified: string[]; unreachable: string[] }
  | { ok: false; reason: string }
> {
  const ttl = Math.min(Math.max(60, Math.round(opts.ttlSeconds ?? DEFAULT_UNLOCK_TTL_SECONDS)), MAX_UNLOCK_TTL_SECONDS);
  const mins = Math.round(ttl / 60);
  const bioOff = process.env.HUSH_BIOMETRY === "off";

  let via: "biometry" | "passkey" | null = null;
  let byName = opts.deviceName ?? defaultDeviceName();

  if (!bioOff || opts.authenticateFn) {
    const authFn = opts.authenticateFn ?? authenticate;
    const bio = await authFn(`Unlock your trusted hush devices for ${mins} min`, 60_000);
    if (bio === "ok") {
      via = "biometry";
    } else if (bio === "denied") {
      return { ok: false, reason: "Biometric verification was cancelled or denied." };
    }
  }

  if (!via) {
    if (opts.webAuthnFn) {
      const r = await opts.webAuthnFn(ttl);
      if (r.ok) {
        via = "passkey";
        if (r.device) byName = r.device;
      } else {
        return { ok: false, reason: r.reason ?? "Passkey verification was denied." };
      }
    } else if (!bioOff && webAuthnApprovalAvailable()) {
      const outcome = await requestWebAuthnApproval(
        {
          action: "unlock",
          summary: `Unlock your trusted hush devices for ${mins} min`,
          detail: [`Device:  ${byName}`, `Scope:  ${detectNetworkInfo().scope}`],
          code: String(Math.floor(1000 + Math.random() * 9000)),
          ttlSeconds: ttl,
        },
        90_000,
      );
      if (outcome && (outcome.decision === "once" || outcome.decision === "session") && outcome.via === "biometry") {
        via = "passkey";
        if (outcome.device) byName = outcome.device;
      } else {
        return { ok: false, reason: outcome?.note ?? "Passkey verification was denied or timed out." };
      }
    }
  }

  if (!via) {
    return {
      ok: false,
      reason: "No biometric reader or paired phone passkey is available here. Pair a phone passkey or unlock from a Mac with Touch ID.",
    };
  }

  const id = requireIdentity();
  const signer = meshSigner(id);
  const net = detectNetworkInfo();
  const grant = issueMeshUnlockGrant(signer, { issuedBy: byName, scope: net.scope, via, ttlSeconds: ttl });

  const st = loadMeshState();
  saveMeshState({ ...st, grant });

  const notified: string[] = [];
  const unreachable: string[] = [];
  const peers = loadTrustedDevices();
  await Promise.all(
    peers.map(async (peer) => {
      if (!peer.url) return;
      try {
        const res = await meshFetchJson<{ ok?: boolean }>(peer.url, "POST", "/mesh/unlock", {
          signer,
          body: { grant },
          timeoutMs: 2500,
        });
        if (res.status === 200 && res.data.ok) notified.push(peer.name);
        else unreachable.push(peer.name);
      } catch {
        unreachable.push(peer.name);
      }
    }),
  );

  return { ok: true, grant, notified, unreachable };
}

/** Immediately lock this device and broadcast revocation of the active grant to all trusted peers. */
export async function lockMeshDevices(): Promise<{ locked: true; notified: string[] }> {
  const st = loadMeshState();
  const grantId = st.grant?.grantId;
  const revoked = new Set(st.revoked);
  if (grantId) revoked.add(grantId);
  const { grant: _drop, ...rest } = st;
  saveMeshState({ ...rest, revoked: [...revoked] });

  const notified: string[] = [];
  const peers = loadTrustedDevices();
  if (peers.length) {
    let signer: Signer | null = null;
    try {
      signer = meshSigner();
    } catch {
      signer = null;
    }
    if (signer) {
      await Promise.all(
        peers.map(async (peer) => {
          if (!peer.url) return;
          try {
            const res = await meshFetchJson<{ ok?: boolean }>(peer.url, "POST", "/mesh/lock", {
              signer: signer!,
              body: grantId ? { grantId } : {},
              timeoutMs: 2000,
            });
            if (res.status === 200 && res.data.ok) notified.push(peer.name);
          } catch { /* peer offline */ }
        }),
      );
    }
  }
  return { locked: true, notified };
}

/**
 * Return the active, cryptographically verified biometric unlock grant for this mesh, or null.
 * Checks local state first; if absent/expired and `pollPeers` is true, queries reachable trusted
 * computers on LAN/Tailnet (1.5s timeout) so bio-auth on one machine immediately unlocks the rest.
 */
export async function activeMeshUnlock(opts: { pollPeers?: boolean } = {}): Promise<{
  grant: MeshUnlockGrant;
  deviceName: string;
  remainingMs: number;
} | null> {
  const trusted = loadTrustedDevices();
  const passkeys = loadWebAuthnDevices();
  const st = loadMeshState();
  if (!st.grant && trusted.length === 0 && passkeys.length === 0) return null;

  let signer: Signer;
  try {
    signer = meshSigner();
  } catch {
    return null;
  }
  const selfSpk = encodeSpk(signer.spk);
  const verifyOpts = { requireRemoteUnlock: st.requireRemoteUnlock };

  if (st.grant) {
    const check = verifyMeshUnlockGrant(st.grant, trusted, selfSpk, st.revoked, Date.now(), verifyOpts);
    if (check.ok) return { grant: st.grant, deviceName: check.deviceName, remainingMs: check.remainingMs };
  }

  if (opts.pollPeers === false || trusted.length === 0) return null;

  const results = await Promise.all(
    trusted
      .filter((p) => Boolean(p.url))
      .map(async (peer) => {
        try {
          const r = await meshFetchJson<{ grant?: MeshUnlockGrant | null; revoked?: string[] }>(
            peer.url,
            "GET",
            "/mesh/unlock",
            { signer, timeoutMs: 1500 },
          );
          if (r.status !== 200) return null;
          return { peer, grant: r.data.grant ?? null, revoked: Array.isArray(r.data.revoked) ? r.data.revoked : [] };
        } catch {
          return null;
        }
      }),
  );

  const mergedRevoked = new Set(st.revoked);
  for (const r of results) {
    if (!r) continue;
    for (const id of r.revoked) if (typeof id === "string") mergedRevoked.add(id);
  }
  const revokedList = [...mergedRevoked].slice(-MAX_REVOKED_GRANTS);

  for (const r of results) {
    if (!r?.grant) continue;
    const check = verifyMeshUnlockGrant(r.grant, trusted, selfSpk, revokedList, Date.now(), verifyOpts);
    if (check.ok) {
      saveMeshState({ ...st, grant: r.grant, revoked: revokedList });
      return { grant: r.grant, deviceName: check.deviceName, remainingMs: check.remainingMs };
    }
  }
  if (revokedList.length !== st.revoked.length) {
    saveMeshState({ ...st, revoked: revokedList });
  }
  return null;
}

/** Whether any trusted computer in the mesh has a reachable URL for live peer approval. */
export function hasMeshPeerApprovers(): boolean {
  return loadTrustedDevices().some((d) => Boolean(d.url));
}

/** Forward a live approval prompt directly over LAN/Tailnet (E2E encrypted) to a reachable trusted computer. */
export async function requestMeshPeerApproval(
  req: MeshPeerApprovalRequest,
  timeoutMs = 120_000,
): Promise<MeshPeerApprovalOutcome | null> {
  const peers = loadTrustedDevices().filter((d) => Boolean(d.url));
  if (!peers.length) return null;
  let id: Opener;
  let signer: Signer;
  let myX: Identity;
  try {
    id = requireIdentity();
    signer = meshSigner(id);
    myX = meshTransportKey(id);
  } catch {
    return null;
  }
  const mySpk = encodeSpk(signer.spk);
  const reqHash = sha256Hex(canonicalJson(req));
  for (const peer of peers) {
    try {
      const body = peer.xpk
        ? { box: sealMeshEnvelope(JSON.stringify(req), peer.xpk, `approve-req:${peer.spk}`) }
        : req;
      const r = await meshFetchJson<
        { box?: MeshBox } & Partial<MeshPeerApprovalOutcome> & { spk?: string; sig?: string; error?: string }
      >(peer.url, "POST", "/mesh/approve", {
        signer,
        body,
        timeoutMs: Math.min(Math.max(2000, timeoutMs), 120_000),
      });
      if (r.status !== 200) continue;
      const decoded = r.data.box
        ? (parseJson(openMeshEnvelope(r.data.box, myX, `approve-res:${mySpk}`)) as Partial<MeshPeerApprovalOutcome> & {
            spk?: string;
            sig?: string;
          })
        : r.data;
      if (!decoded.decision || !decoded.spk || !decoded.sig || !decoded.via) continue;
      if (!safeEqual(decoded.spk, peer.spk)) continue;
      const devName = decoded.device ?? peer.name;
      const sigPayload = `hush/mesh-approve-res/v1\n${reqHash}\n${decoded.decision}\n${decoded.via}\n${devName}`;
      if (!verifyText(decodeSpk(peer.spk), sigPayload, decoded.sig)) continue;
      if (req.biometry && decoded.decision !== "deny" && decoded.decision !== "timeout" && decoded.via !== "biometry") {
        continue;
      }
      return {
        decision: decoded.decision,
        via: decoded.via,
        device: devName,
        note: decoded.note ?? `answered on ${devName} (${decoded.via})`,
      };
    } catch {
      // Try next trusted peer
    }
  }
  return null;
}

/** Revoke a trusted computer (removing it from the mesh AND global library vault) or a WebAuthn passkey. */
export async function revokeDevice(
  idOrName: string,
  kind?: "computer" | "passkey",
): Promise<{ removed: string; kind: "computer" | "passkey"; reEncrypted: number }> {
  if (kind !== "computer") {
    const passkeys = loadWebAuthnDevices();
    const hit = passkeys.find((d) => d.id === idOrName || d.name.toLowerCase() === idOrName.toLowerCase());
    if (hit) {
      removeWebAuthnDevice(hit.id);
      await lockMeshDevices();
      return { removed: hit.name, kind: "passkey", reEncrypted: 0 };
    }
    if (kind === "passkey") throw new ValidationError(`No paired phone or passkey named "${idOrName}".`);
  }

  const removed = removeTrustedDeviceRecord(idOrName);
  if (!removed) throw new ValidationError(`No trusted device named "${idOrName}".`);

  let reEncrypted = 0;
  const globalVault = openGlobal();
  if (globalVault) {
    const id = requireIdentity();
    const rec =
      (removed.vaultRecipient && Object.values(globalVault.data.recipients).find((r) => r.name === removed.vaultRecipient)) ||
      Object.values(globalVault.data.recipients).find((r) => r.pk === removed.pk);
    if (rec && globalVault.canRead(id)) {
      try {
        const r = globalVault.removeRecipient(id, rec.name);
        globalVault.save();
        saveMeshBase(globalVault.data);
        reEncrypted = r.reEncrypted;
      } catch { /* last key guard */ }
    }
  }
  await lockMeshDevices();
  return { removed: removed.name, kind: "computer", reEncrypted };
}

/** Update or clear the non-secret push notification webhook URL (ntfy.sh / Pushover / etc.). */
export function setMeshNotifyUrl(url: string | null): string | null {
  const clean = url && url.trim() ? url.trim() : null;
  saveNotifyUrl(clean);
  return loadNotifyUrl() ?? null;
}

/** Unified snapshot for both `hush devices` and `GET /api/devices` in `hush ui`. */
export async function devicesOverview(activeServer?: DeviceMeshServer | null): Promise<{
  self: {
    name: string;
    tailnetDns: string | null;
    tailnetIp: string | null;
    lanIp: string | null;
    scope: PeerScope;
    tailnetOnly: boolean;
    biometryAvailable: boolean;
    biometryLabel: string;
    meshUrl: string | null;
    serving: boolean;
    requireRemoteUnlock: boolean;
    notifyUrl: string | null;
  };
  computers: TrustedDevice[];
  passkeys: Pick<WebAuthnDevice, "id" | "name" | "rpId" | "origin" | "pairedAt">[];
  unlock: {
    active: true;
    by: string;
    via: "biometry" | "passkey";
    scope: PeerScope;
    expiresAt: number;
    remainingMs: number;
  } | null;
  pairing: MeshPairingSession | null;
}> {
  const net = detectNetworkInfo();
  const bio = biometryStatus();
  const st = loadMeshState();
  const computers = loadTrustedDevices();
  const passkeys = loadWebAuthnDevices().map(({ id, name, rpId, origin, pairedAt }) => ({
    id,
    name,
    rpId,
    origin,
    pairedAt,
  }));
  const unlocked = await activeMeshUnlock({ pollPeers: computers.some((c) => Boolean(c.url)) });
  return {
    self: {
      name: net.name,
      tailnetDns: net.tailnetDns,
      tailnetIp: net.tailnetIp,
      lanIp: net.lanIp,
      scope: net.scope,
      tailnetOnly: activeServer ? activeServer.tailnetOnly : Boolean(net.tailnetIp),
      biometryAvailable: bio.available,
      biometryLabel: bio.kind === "none" ? "Biometry" : bio.kind,
      meshUrl: activeServer?.url || st.serverUrl || null,
      serving: Boolean(activeServer?.url),
      requireRemoteUnlock: Boolean(st.requireRemoteUnlock),
      notifyUrl: loadNotifyUrl() ?? null,
    },
    computers,
    passkeys,
    unlock: unlocked
      ? {
          active: true,
          by: unlocked.deviceName,
          via: unlocked.grant.via,
          scope: unlocked.grant.scope,
          expiresAt: unlocked.grant.expiresAt,
          remainingMs: unlocked.remainingMs,
        }
      : null,
    pairing: activeServer?.currentPairing() ?? null,
  };
}
