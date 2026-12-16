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
import { createConnection } from "node:net";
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
import { existsSync, mkdirSync, readFileSync, unlinkSync } from "node:fs";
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
export type PeerScope = "auto" | "tailnet" | "lan" | "tunnel";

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
  /** Primary (most recently working) endpoint URL. */
  url: string;
  /** All known reachable endpoints for automatic failover (Tailnet, LAN, ZeroTier/WireGuard, optional HTTPS tunnel). */
  urls?: string[];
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
  /** Additional fallback endpoints (e.g. LAN, ZeroTier, WireGuard, custom HTTPS tunnel). */
  us?: string[];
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
  serverUrls?: string[];
  serverPid?: number;
  /** Last collision-free primary port chosen automatically when `--port` was not pinned. */
  preferredPort?: number;
  /** Last collision-free companion LAN/overlay HTTP port chosen when TLS is active on the primary port. */
  preferredLanPort?: number;
  /** Optional custom HTTPS tunnel endpoint (Cloudflare Tunnel, Twingate, ngrok, reverse proxy). */
  tunnelUrl?: string;
  /** When true, restrict binding & connections strictly to Tailscale (disable automatic LAN/overlay fallback). */
  tailnetOnly?: boolean;
  /** When true (recommended for headless machines), refuse self-signed software unlocks; only accept remote trusted devices or WebAuthn passkeys. */
  requireRemoteUnlock?: boolean;
}

export interface PeerLiveStatus {
  state: "synced" | "out-of-sync" | "offline" | "needs-url";
  via?: "tailnet" | "lan" | "overlay" | "tunnel";
  latencyMs?: number;
  remoteKeyCount?: number;
  unlocked?: boolean;
  reason?: string;
  nextStep?: string;
}

export interface MeshSyncPeerDetail {
  device: string;
  status: "up-to-date" | "synced" | "error" | "needs-url";
  via?: "tailnet" | "lan" | "overlay" | "tunnel";
  addedKeys: number;
  updatedKeys: number;
  remoteAddedKeys?: number;
  remoteUpdatedKeys?: number;
  totalKeys?: number;
  error?: string;
  nextStep?: string;
}

export interface MeshSyncSummary {
  synced: string[];
  skipped: string[];
  addedKeys: number;
  updatedKeys: number;
  conflicts: number;
  errors: { device: string; error: string }[];
  details: MeshSyncPeerDetail[];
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
const meshControlFile = (): string => join(hushHome(), "mesh-control.json");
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

const PRIVATE_DNS_SUFFIXES = [
  ".local",
  ".internal",
  ".lan",
  ".home.arpa",
  ".corp",
  ".private",
  ".int",
  ".zt",
  ".twingate",
  ".nebula",
  ".wg",
];

const METADATA_HOSTS = new Set(["metadata.google.internal", "metadata.goog", "metadata", "instance-data"]);

function isMetadataOrLinkLocalHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (METADATA_HOSTS.has(h) || h.endsWith(".metadata.google.internal")) return true;
  if (h.startsWith("169.254.") || h.startsWith("fd00:ec2::254")) return true;
  return false;
}

/** Ensure an outbound peer URL points only at Tailnet, LAN, private overlay (ZeroTier/Twingate/WireGuard), or loopback. */
export function assertPrivatePeerUrl(raw: string): { url: string; scope: "tailnet" | "lan" } {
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
  if (isMetadataOrLinkLocalHost(host)) {
    throw new ValidationError(`Refusing to connect to public host "${host}" — cloud metadata hosts are never allowed.`);
  }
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
  if (PRIVATE_DNS_SUFFIXES.some((sfx) => host.endsWith(sfx) && host.length > sfx.length)) {
    return { url: cleanOrigin, scope: "lan" };
  }
  throw new ValidationError(
    `Refusing to connect to public host "${host}" — trusted devices only communicate over your Tailnet, local network (LAN/ZeroTier/Twingate/WireGuard), or an explicit --tunnel https:// endpoint.`,
  );
}

/**
 * Validate a peer endpoint URL. Accepts private/overlay endpoints (`assertPrivatePeerUrl`)
 * and, when `allowTunnel` is true, explicit `https://` custom tunnel endpoints (Cloudflare Tunnel,
 * Twingate HTTPS, ngrok, reverse proxy) while still refusing plain HTTP, credentials, and metadata IPs.
 */
export function assertPeerUrl(raw: string, opts: { allowTunnel?: boolean } = {}): { url: string; scope: "tailnet" | "lan" | "tunnel" } {
  try {
    return assertPrivatePeerUrl(raw);
  } catch (err) {
    if (!opts.allowTunnel) throw err;
  }
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new ValidationError(`Not a valid tunnel URL: "${raw}"`);
  }
  if (u.protocol !== "https:") {
    throw new ValidationError("Custom tunnel URLs must use https:// (never plain http:// over the public Internet).");
  }
  if (u.username || u.password) {
    throw new ValidationError("Tunnel URL must not contain credentials.");
  }
  const host = u.hostname.toLowerCase();
  if (!host || !host.includes(".") || isMetadataOrLinkLocalHost(host)) {
    throw new ValidationError(`Refusing invalid tunnel host "${host}".`);
  }
  return { url: `${u.protocol}//${u.host}`, scope: "tunnel" };
}

/** Collect all non-internal private/overlay IPv4 addresses (LAN Wi-Fi, Ethernet, ZeroTier, WireGuard, Twingate). */
export function detectAllPrivateIPv4s(excludeIp?: string | null): string[] {
  const ifaces = networkInterfaces();
  const lan: string[] = [];
  const overlay: string[] = [];
  for (const [ifaceName, entries] of Object.entries(ifaces)) {
    const isOverlayIface = /^(zt|wg|utun|tun|nebula|twingate)/i.test(ifaceName);
    for (const info of entries ?? []) {
      if (info.internal || info.family !== "IPv4") continue;
      if (excludeIp && info.address === excludeIp) continue;
      const cls = classifyRemoteIp(info.address);
      if (cls === "lan" && !isOverlayIface) lan.push(info.address);
      else if (cls === "lan" || cls === "tailnet") overlay.push(info.address);
    }
  }
  const rankLan = (ip: string) => (ip.startsWith("192.168.") ? 0 : ip.startsWith("10.") ? 1 : 2);
  lan.sort((a, b) => rankLan(a) - rankLan(b));
  overlay.sort((a, b) => rankLan(a) - rankLan(b));
  return [...new Set([...lan, ...overlay])];
}

/** Pick this machine's best RFC1918 LAN IPv4 address (excluding loopback, Tailscale, and link-local). */
export function detectLanIPv4(): string | null {
  for (const ip of detectAllPrivateIPv4s()) {
    if (classifyRemoteIp(ip) === "lan") return ip;
  }
  return null;
}

export function detectNetworkInfo(): {
  name: string;
  tailnetDns: string | null;
  tailnetIp: string | null;
  lanIp: string | null;
  lanIps: string[];
  scope: PeerScope;
} {
  const tailnetDns = tailnetName();
  const tailnetIp = tailnetIPv4();
  const lanIps = detectAllPrivateIPv4s(tailnetIp);
  const lanIp = lanIps.find((ip) => classifyRemoteIp(ip) === "lan") ?? lanIps[0] ?? null;
  return {
    name: defaultDeviceName(),
    tailnetDns,
    tailnetIp,
    lanIp,
    lanIps,
    scope: tailnetDns || tailnetIp ? (lanIp ? "auto" : "tailnet") : "lan",
  };
}

function endpointCategory(rawUrl: string): "tailnet" | "lan" | "overlay" | "tunnel" {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase();
    if (host.endsWith(".ts.net")) return "tailnet";
    const cls = classifyRemoteIp(host);
    if (cls === "tailnet") return "tailnet";
    if (cls === "lan" || cls === "loopback" || host === "localhost") {
      return host.startsWith("192.168.") || host === "127.0.0.1" || host === "localhost" ? "lan" : "overlay";
    }
    if (PRIVATE_DNS_SUFFIXES.some((sfx) => host.endsWith(sfx))) return "lan";
    return "tunnel";
  } catch {
    return "tunnel";
  }
}

/** Deduplicate and order a peer's endpoints: Tailnet first when both machines have Tailscale, LAN first otherwise, then overlays & custom HTTPS tunnels. */
export function orderedPeerUrls(
  urls: readonly string[],
  localNet: { tailnetIp?: string | null; tailnetDns?: string | null } = detectNetworkInfo(),
): string[] {
  const unique = [...new Set(urls.map((u) => u.trim()).filter(Boolean))];
  const hasLocalTailnet = Boolean(localNet.tailnetIp || localNet.tailnetDns);
  const rank = (u: string): number => {
    const cat = endpointCategory(u);
    if (hasLocalTailnet) {
      return cat === "tailnet" ? 0 : cat === "lan" ? 1 : cat === "overlay" ? 2 : 3;
    }
    return cat === "lan" ? 0 : cat === "overlay" ? 1 : cat === "tunnel" ? 2 : 3;
  };
  return unique.sort((a, b) => rank(a) - rank(b));
}

function peerAllUrls(peer: Pick<TrustedDevice, "url" | "urls">): string[] {
  const raw = [peer.url, ...(Array.isArray(peer.urls) ? peer.urls : [])].filter(
    (u): u is string => typeof u === "string" && u.trim().length > 0,
  );
  return [...new Set(raw)];
}

// ------------------------------------------------------------------ storage

const isValidPeerScope = (s: unknown): s is PeerScope => s === "auto" || s === "tailnet" || s === "lan" || s === "tunnel";

function isTrustedDevice(x: unknown): x is TrustedDevice {
  const d = x as TrustedDevice;
  return (
    Boolean(d) &&
    typeof d.id === "string" &&
    typeof d.name === "string" &&
    typeof d.spk === "string" &&
    typeof d.pk === "string" &&
    typeof d.url === "string" &&
    isValidPeerScope(d.scope) &&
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
    isValidPeerScope(g.scope) &&
    (g.via === "biometry" || g.via === "passkey") &&
    typeof g.issuedAt === "number" &&
    typeof g.expiresAt === "number" &&
    typeof g.sig === "string"
  );
}

export function loadMeshState(): MeshState {
  const raw = readJsonFile<Partial<MeshState>>(meshStateFile(), {});
  const revoked = Array.isArray(raw.revoked) ? raw.revoked.filter((x): x is string => typeof x === "string") : [];
  const validPort = (n: unknown): number | undefined =>
    typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 65535 ? n : undefined;
  const preferredPort = validPort(raw.preferredPort);
  const preferredLanPort = validPort(raw.preferredLanPort);
  const serverUrls = Array.isArray(raw.serverUrls) ? raw.serverUrls.filter((x): x is string => typeof x === "string" && x.length > 0) : undefined;
  return {
    ...(isMeshUnlockGrant(raw.grant) ? { grant: raw.grant } : {}),
    revoked: revoked.slice(-MAX_REVOKED_GRANTS),
    ...(typeof raw.serverUrl === "string" ? { serverUrl: raw.serverUrl } : {}),
    ...(serverUrls?.length ? { serverUrls } : {}),
    ...(typeof raw.serverPid === "number" ? { serverPid: raw.serverPid } : {}),
    ...(preferredPort !== undefined ? { preferredPort } : {}),
    ...(preferredLanPort !== undefined ? { preferredLanPort } : {}),
    ...(typeof raw.tunnelUrl === "string" && raw.tunnelUrl ? { tunnelUrl: raw.tunnelUrl } : {}),
    ...(raw.tailnetOnly === true ? { tailnetOnly: true } : {}),
    ...(raw.requireRemoteUnlock === true ? { requireRemoteUnlock: true } : {}),
  };
}

function saveMeshState(state: MeshState): void {
  const clean: MeshState = {
    ...(state.grant ? { grant: state.grant } : {}),
    revoked: state.revoked.slice(-MAX_REVOKED_GRANTS),
    ...(state.serverUrl ? { serverUrl: state.serverUrl } : {}),
    ...(state.serverUrls?.length ? { serverUrls: [...new Set(state.serverUrls)] } : {}),
    ...(state.serverPid ? { serverPid: state.serverPid } : {}),
    ...(state.preferredPort ? { preferredPort: state.preferredPort } : {}),
    ...(state.preferredLanPort ? { preferredLanPort: state.preferredLanPort } : {}),
    ...(state.tunnelUrl ? { tunnelUrl: state.tunnelUrl } : {}),
    ...(state.tailnetOnly ? { tailnetOnly: true } : {}),
    ...(state.requireRemoteUnlock ? { requireRemoteUnlock: true } : {}),
  };
  writeOwnerFile(meshStateFile(), JSON.stringify(clean, null, 2) + "\n");
}

/** Configure or clear an explicit custom HTTPS tunnel URL (Cloudflare Tunnel, Twingate, ngrok, reverse proxy). */
export function setMeshTunnelUrl(raw: string | null): string | null {
  const st = loadMeshState();
  if (!raw || !raw.trim()) {
    const next = { ...st };
    delete next.tunnelUrl;
    saveMeshState(next);
    return null;
  }
  const checked = assertPeerUrl(raw, { allowTunnel: true });
  saveMeshState({ ...st, tunnelUrl: checked.url });
  return checked.url;
}

/** Toggle strict Tailnet-only lockdown (disables automatic LAN/ZeroTier/overlay fallback when enabled). */
export function setMeshTailnetOnly(enabled: boolean): MeshState {
  const st = loadMeshState();
  const next: MeshState = { ...st, ...(enabled ? { tailnetOnly: true } : {}) };
  if (!enabled) delete next.tailnetOnly;
  saveMeshState(next);
  return next;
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
  let text = raw.trim().replace(/^["'`]+|["'`]+$/g, "").trim();
  // Forgiving paste: if a user copied the entire `hush devices join hushdev1:...` command
  // into `hush ui → Join with code`, extract the `hushdev1:...` token automatically.
  if (!text.startsWith(PAIRING_PREFIX)) {
    const m = /(?:^|[\s"'`])(hushdev1:[A-Za-z0-9_-]+)/.exec(text);
    if (m) text = m[1];
  }
  if (!text.startsWith(PAIRING_PREFIX)) {
    throw new ValidationError(
      `Invalid pairing code — paste the code starting with "${PAIRING_PREFIX}" (or the full \`hush devices join hushdev1:...\` line).`,
    );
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
    !isValidPeerScope(parsed.sc)
  ) {
    throw new ValidationError("Pairing code is incomplete or corrupted.");
  }
  decodeSpk(parsed.k);
  if (parsed.x !== undefined) {
    if (typeof parsed.x !== "string") throw new ValidationError("Pairing code transport key is malformed.");
    decodePub(parsed.x);
  }
  const allowTunnel = parsed.sc === "tunnel";
  const { url } = assertPeerUrl(parsed.u, { allowTunnel });
  const extraUrls: string[] = [];
  if (Array.isArray(parsed.us)) {
    for (const rawExtra of parsed.us) {
      if (typeof rawExtra !== "string") continue;
      try {
        const checked = assertPeerUrl(rawExtra, { allowTunnel });
        if (checked.url !== url && !extraUrls.includes(checked.url)) extraUrls.push(checked.url);
      } catch { /* skip invalid fallback URL */ }
    }
  }
  return {
    u: url,
    ...(extraUrls.length ? { us: extraUrls } : {}),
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

function describeFetchError(err: unknown, url: string): string {
  const e = err as { name?: string; message?: string; code?: string; cause?: { code?: string; message?: string } };
  if (e?.name === "AbortError") return `timed out connecting to ${url}`;
  const code = e?.cause?.code ?? e?.code ?? "";
  const causeMsg = e?.cause?.message ?? "";
  if (code === "ECONNREFUSED") return `cannot reach ${url} (connection refused — is hush running on that machine?)`;
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return `cannot resolve ${url} (check Tailscale / network)`;
  if (code === "ETIMEDOUT" || code === "UND_ERR_CONNECT_TIMEOUT") return `timed out connecting to ${url}`;
  if (code.startsWith("ERR_SSL_") || /ssl|tls|protocol version|wrong version/i.test(causeMsg)) {
    return `TLS handshake failed at ${url} — another service may be using that port (${causeMsg || code})`;
  }
  if (code || causeMsg) return `${url}: ${causeMsg || code}`;
  return e?.message || `fetch failed (${url})`;
}

async function meshFetchJson<T>(
  peerUrl: string,
  method: "GET" | "POST",
  path: string,
  opts: { body?: unknown; signer?: Signer; timeoutMs?: number; allowTunnel?: boolean; signal?: AbortSignal } = {},
): Promise<{ status: number; data: T }> {
  if (opts.signal?.aborted) throw new Error("request aborted");
  const { url: origin } = assertPeerUrl(peerUrl, { allowTunnel: opts.allowTunnel });
  const bodyStr = opts.body === undefined ? "" : JSON.stringify(opts.body);
  const sigHeaders = opts.signer ? signMeshRequest(opts.signer, method, path, bodyStr) : {};
  const controller = new AbortController();
  const timeoutMs = Math.min(Math.max(500, opts.timeoutMs ?? 8000), 120_000);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  const onAbort = () => controller.abort();
  opts.signal?.addEventListener("abort", onAbort, { once: true });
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
  } catch (err) {
    throw new Error(describeFetchError(err, origin));
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", onAbort);
  }
}

/**
 * Pick the fastest reachable endpoint from a list of candidate URLs (ordered by smart priority:
 * Tailnet first when both sides have Tailscale; LAN first when Tailscale is unavailable; then
 * ZeroTier/WireGuard overlays and custom HTTPS tunnels).
 */
async function pickReachableUrl(
  rawUrls: readonly string[],
  opts: { allowTunnel?: boolean; probeTimeoutMs?: number } = {},
): Promise<string> {
  const ordered = orderedPeerUrls(rawUrls);
  if (ordered.length <= 1) {
    if (!ordered[0]) throw new ValidationError("No reachable endpoint URL for this device.");
    return ordered[0];
  }
  const probeTimeoutMs = opts.probeTimeoutMs ?? 1500;
  for (const candidate of ordered) {
    try {
      const res = await meshFetchJson<{ ok?: boolean }>(candidate, "GET", "/mesh/health", {
        timeoutMs: probeTimeoutMs,
        allowTunnel: opts.allowTunnel,
      });
      if (res.status === 200 && res.data.ok) return candidate;
    } catch { /* try next endpoint */ }
  }
  // Fall back to first ordered URL so the real call surfaces a descriptive error.
  return ordered[0];
}

/**
 * Deterministic, zero-secret fingerprint of this machine's encrypted global library vault.
 * Identical on two devices if and only if they hold the exact same encrypted keys & values
 * (never decrypts values and never exposes key names).
 */
export function globalVaultFingerprint(): { vaultId: string | null; hash: string; keyCount: number; setCount: number } {
  const v = openGlobal();
  if (!v) return { vaultId: null, hash: "empty", keyCount: 0, setCount: 0 };
  const rows: string[] = [];
  const envs = Object.keys(v.data.envs).sort();
  let keyCount = 0;
  for (const env of envs) {
    const entries = v.data.envs[env] ?? {};
    const keys = Object.keys(entries).sort();
    for (const k of keys) {
      keyCount++;
      rows.push(`${env}\0${k}\0${entries[k].ct}`);
    }
  }
  const hash = sha256Hex(`${v.data.id}\n${rows.join("\n")}`).slice(0, 24);
  return { vaultId: v.data.id, hash, keyCount, setCount: envs.length };
}

/**
 * Self-healing port rediscovery: if a paired peer moved to a different auto-selected port
 * (e.g. another app took 8790/8791 and hush moved to 8792), probe ports 8790..8805 on the
 * peer's ALREADY-PINNED private/Tailnet hosts and cryptographically verify `res.spk === peer.spk`.
 */
async function rediscoverPeerEndpoint(
  peer: TrustedDevice,
  signer: Signer,
  triedUrls: readonly string[],
): Promise<{ url: string; urls: string[] } | null> {
  const triedSet = new Set(triedUrls);
  const hostProtos: { protocol: string; hostname: string; cat: ReturnType<typeof endpointCategory> }[] = [];
  const seenHost = new Set<string>();
  for (const raw of triedUrls) {
    try {
      const u = new URL(raw);
      const cat = endpointCategory(raw);
      if (cat === "tunnel") continue; // public tunnel hostnames don't shift across 8790..8805
      const key = `${u.protocol}//${u.hostname.toLowerCase()}`;
      if (seenHost.has(key)) continue;
      seenHost.add(key);
      hostProtos.push({ protocol: u.protocol, hostname: u.hostname, cat });
    } catch { /* ignore */ }
  }
  if (!hostProtos.length) return null;

  const candidates: string[] = [];
  for (const hp of hostProtos.slice(0, 3)) {
    for (let p = DEFAULT_MESH_PORT; p <= DEFAULT_MESH_PORT + 15; p++) {
      const candidate = `${hp.protocol}//${hp.hostname}:${p}`;
      if (!triedSet.has(candidate) && !candidates.includes(candidate)) candidates.push(candidate);
    }
  }
  if (!candidates.length) return null;

  const probes = candidates.map(async (candidate) => {
    const res = await meshFetchJson<{ ok?: boolean; spk?: string; urls?: string[] }>(candidate, "GET", "/mesh/ping", {
      signer,
      timeoutMs: 900,
    });
    if (res.status !== 200 || !res.data.ok || typeof res.data.spk !== "string" || !safeEqual(res.data.spk, peer.spk)) {
      throw new Error("not matching peer");
    }
    return { candidate, urls: Array.isArray(res.data.urls) ? res.data.urls : [] };
  });

  let winner: { candidate: string; urls: string[] };
  try {
    winner = await Promise.any(probes);
  } catch {
    return null;
  }

  const learned = validatedPeerAnnounceUrls(winner.candidate, winner.urls, peer, peer.scope === "tailnet" ? "tailnet" : "lan");
  const mergedUrls = [...new Set([winner.candidate, ...(learned?.urls ?? [])])];
  saveTrustedDevice({ ...peer, url: winner.candidate, urls: mergedUrls, lastSeen: new Date().toISOString() });

  // Opportunistically announce our own live endpoints back so the peer heals too.
  const st = loadMeshState();
  const myUrl = st.serverUrl ?? "";
  const myUrls = st.serverUrls ?? (myUrl ? [myUrl] : []);
  if (myUrl) {
    void meshFetchJson(winner.candidate, "POST", "/mesh/announce", {
      signer,
      body: { url: myUrl, urls: myUrls },
      timeoutMs: 1500,
    }).catch(() => {});
  }

  return { url: winner.candidate, urls: mergedUrls };
}

/**
 * Send a signed mesh request to a trusted peer, automatically failing over across all known
 * endpoints (Tailnet, LAN, ZeroTier/WireGuard, optional HTTPS tunnel), rediscovering moved
 * ports on the peer's pinned host when needed, and remembering whichever worked.
 */
async function meshFetchPeer<T>(
  peer: TrustedDevice,
  method: "GET" | "POST",
  path: string,
  opts: { body?: unknown; signer?: Signer; timeoutMs?: number; allowRediscover?: boolean; signal?: AbortSignal } = {},
): Promise<{ status: number; data: T; usedUrl: string; recovered?: boolean }> {
  const allowTunnel = peer.scope === "tunnel";
  const all = peerAllUrls(peer);
  if (!all.length) throw new ValidationError(`No sync URL recorded for "${peer.name}".`);
  const ordered = orderedPeerUrls(all);
  const fullTimeout = opts.timeoutMs ?? 8000;

  // For long-running interactive endpoints (like live remote approval), pick a live transport first
  // so we never stall for 120s on a dead Tailnet URL while LAN is right next to us.
  if (ordered.length > 1 && fullTimeout > 15_000) {
    const chosen = await pickReachableUrl(ordered, { allowTunnel, probeTimeoutMs: 1800 });
    try {
      const res = await meshFetchJson<T>(chosen, method, path, { ...opts, allowTunnel });
      if (chosen !== peer.url) {
        saveTrustedDevice({ ...peer, url: chosen, urls: all });
      }
      return { ...res, usedUrl: chosen };
    } catch (err) {
      if (opts.signer && opts.allowRediscover !== false) {
        const found = await rediscoverPeerEndpoint(peer, opts.signer, ordered);
        if (found) {
          const res = await meshFetchJson<T>(found.url, method, path, { ...opts, allowTunnel });
          return { ...res, usedUrl: found.url, recovered: true };
        }
      }
      throw err;
    }
  }

  let lastErr: unknown;
  let lastForbidden: { status: number; data: T; usedUrl: string } | null = null;
  for (let i = 0; i < ordered.length; i++) {
    const candidate = ordered[i];
    const isLast = i === ordered.length - 1;
    const attemptTimeout = !isLast ? Math.min(fullTimeout, 3500) : fullTimeout;
    try {
      const res = await meshFetchJson<T>(candidate, method, path, { ...opts, timeoutMs: attemptTimeout, allowTunnel });
      // If a fallback endpoint returned 403 (e.g. a legacy v0.15.0 peer refusing LAN while Tailnet works),
      // keep trying remaining endpoints before surfacing the 403.
      if (res.status === 403 && !isLast) {
        lastForbidden = { ...res, usedUrl: candidate };
        continue;
      }
      if (res.status === 200 && candidate !== peer.url) {
        saveTrustedDevice({ ...peer, url: candidate, urls: all });
      }
      return { ...res, usedUrl: candidate };
    } catch (err) {
      lastErr = err;
    }
  }
  if (lastForbidden) return lastForbidden;

  // All saved URLs failed — try cryptographic port rediscovery on the peer's pinned hosts!
  if (opts.signer && opts.allowRediscover !== false) {
    const found = await rediscoverPeerEndpoint(peer, opts.signer, ordered);
    if (found) {
      const res = await meshFetchJson<T>(found.url, method, path, { ...opts, timeoutMs: fullTimeout, allowTunnel });
      return { ...res, usedUrl: found.url, recovered: true };
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

function probeTcpConnect(port: number, host: string, timeoutMs = 120): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = createConnection({ port, host });
    let done = false;
    const finish = (busy: boolean) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(busy);
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => finish(true));
    sock.once("timeout", () => finish(false));
    sock.once("error", () => finish(false));
  });
}

/**
 * Check whether another process is already listening on `port` across loopback
 * or the target interface. Catches wildcard `0.0.0.0` listeners on macOS where
 * binding a specific Tailnet IP might otherwise shadow or collide with them.
 */
async function isPortBusy(port: number, bindHost: string): Promise<boolean> {
  const hosts = new Set<string>(["127.0.0.1"]);
  if (bindHost && bindHost !== "0.0.0.0" && bindHost !== "::" && bindHost !== "127.0.0.1") {
    hosts.add(bindHost);
  }
  const checks = await Promise.all([...hosts].map((h) => probeTcpConnect(port, h)));
  return checks.some(Boolean);
}

function listenOnce(server: Server, port: number, host: string): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
}

function validatedPeerAnnounceUrl(
  rawUrl: unknown,
  peer: TrustedDevice,
  callerIpScope: NetworkScope,
  strictTailnetOnly = false,
): string | null {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  try {
    const parsed = assertPeerUrl(rawUrl, { allowTunnel: peer.scope === "tunnel" });
    if (strictTailnetOnly && peer.scope === "tailnet" && parsed.scope !== "tailnet" && callerIpScope !== "loopback") {
      return null;
    }
    return parsed.url;
  } catch {
    return null;
  }
}

function validatedPeerAnnounceUrls(
  rawUrl: unknown,
  rawUrls: unknown,
  peer: TrustedDevice,
  callerIpScope: NetworkScope,
  strictTailnetOnly = false,
): { url: string; urls: string[] } | null {
  const list: string[] = [];
  const primary = validatedPeerAnnounceUrl(rawUrl, peer, callerIpScope, strictTailnetOnly);
  if (primary) list.push(primary);
  if (Array.isArray(rawUrls)) {
    for (const item of rawUrls) {
      const ok = validatedPeerAnnounceUrl(item, peer, callerIpScope, strictTailnetOnly);
      if (ok && !list.includes(ok)) list.push(ok);
    }
  }
  if (!list.length) return null;
  return { url: list[0], urls: list };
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
  /** Keep LAN/overlay enabled (now the default unless `tailnetOnly` is set). */
  allowLan?: boolean;
  /** Strictly lock binding & connections to Tailscale only (disables LAN/ZeroTier/overlay fallback). */
  tailnetOnly?: boolean;
  /** Optional explicit custom HTTPS tunnel URL (Cloudflare Tunnel, Twingate, ngrok, reverse proxy). */
  tunnelUrl?: string;
  /** Start a loopback-only owner-authenticated control server (`~/.hush/mesh-control.json`) so `hush devices pair` and `hush ui` share this running daemon cleanly. */
  enableControl?: boolean;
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
  private _urls: string[] = [];
  private _lanUrl: string | null = null;
  private _port = 0;
  private _lanPort = 0;
  private lanServer: Server | null = null;
  private readonly tunnelUrl: string | null;
  private readonly requestHandler: (req: IncomingMessage, res: ServerResponse) => void;
  private pairing: ActivePairing | null = null;
  private joiningInProgress = false;
  private inflightApprovals = 0;
  private controlServer: Server | null = null;
  private controlToken = "";
  private readonly joinWaiters = new Set<(deviceName: string | null) => void>();
  private readonly seenNonces = new Map<string, number>();
  private readonly whoisCached: (addr: string) => Promise<TailnetCaller | null>;
  private readonly opts: DeviceMeshServerOptions;

  constructor(opts: DeviceMeshServerOptions = {}) {
    this.opts = opts;
    this.name = opts.name ?? defaultDeviceName();
    this.whoisCached = cachedWhois(opts.whoisLookup);

    const net = detectNetworkInfo();
    const st = loadMeshState();
    let tls = opts.tls;
    if (!tls && !opts.noTls && net.tailnetDns) {
      const cert = tailnetCert(net.tailnetDns, join(hushHome(), "certs"));
      if ("cert" in cert) tls = cert;
    }
    this.tlsActive = Boolean(tls);

    const rawTunnel = opts.tunnelUrl ?? st.tunnelUrl ?? null;
    this.tunnelUrl = rawTunnel ? assertPeerUrl(rawTunnel, { allowTunnel: true }).url : null;

    // Default to dual-path resilient mode (Tailnet + LAN + ZeroTier/WireGuard overlays)
    // unless strict `--tailnet-only` (or persisted policy) is explicitly enabled.
    const wantTailnetOnly = opts.allowLan ? false : Boolean(opts.tailnetOnly ?? st.tailnetOnly);
    this.tailnetOnly = Boolean(wantTailnetOnly && net.tailnetIp && !opts.host);

    if (this.tunnelUrl) this.scope = "tunnel";
    else if (this.tailnetOnly) this.scope = "tailnet";
    else if (net.tailnetDns || net.tailnetIp) this.scope = net.lanIps.length ? "auto" : "tailnet";
    else this.scope = "lan";

    const rpId = net.tailnetDns ?? "localhost";
    const initialOrigin = `${this.tlsActive ? "https" : "http"}://${rpId}:${opts.port ?? DEFAULT_MESH_PORT}`;
    this.hub = new WebAuthnHub({
      rpId,
      origin: initialOrigin,
      hostName: this.name,
      getUrls: () => this._urls,
      getMeshStatus: async () => {
        const view = await devicesOverview(this, { checkPeers: true });
        return {
          scope: view.self.scope,
          tailnetOnly: view.self.tailnetOnly,
          vault: view.self.vault,
          unlock: view.unlock,
          computers: view.computers.map((c) => ({
            id: c.id,
            name: c.name,
            scope: c.scope,
            state: c.live?.state ?? "offline",
            via: c.live?.via ?? null,
            latencyMs: c.live?.latencyMs ?? null,
            remoteKeyCount: c.live?.remoteKeyCount ?? null,
            unlocked: Boolean(c.live?.unlocked),
          })),
          passkeys: view.passkeys.map((p) => ({
            id: p.id,
            name: p.name,
            kind: p.kind ?? "webauthn",
            pairedAt: p.pairedAt,
          })),
        };
      },
      onNativeUnlock: async (deviceName, ttlSeconds) => {
        const ttl = Math.min(Math.max(60, Math.round(ttlSeconds)), MAX_UNLOCK_TTL_SECONDS);
        const id = requireIdentity();
        const signer = meshSigner(id);
        const curNet = detectNetworkInfo();
        const grant = issueMeshUnlockGrant(signer, {
          issuedBy: deviceName,
          scope: curNet.scope,
          via: "passkey",
          ttlSeconds: ttl,
        });
        const curState = loadMeshState();
        saveMeshState({ ...curState, grant });
        const notified: string[] = [];
        const unreachable: string[] = [];
        const peers = loadTrustedDevices();
        await Promise.all(
          peers.map(async (peer) => {
            if (!peerAllUrls(peer).length) return;
            try {
              const res = await meshFetchPeer<{ ok?: boolean }>(peer, "POST", "/mesh/unlock", {
                signer,
                body: { grant },
                timeoutMs: 4000,
              });
              if (res.status === 200 && res.data.ok) notified.push(peer.name);
              else unreachable.push(peer.name);
            } catch {
              unreachable.push(peer.name);
            }
          }),
        );
        this.opts.onEvent?.({ kind: "unlocked", device: deviceName, detail: `unlocked mesh for ${Math.round(ttl / 60)}m (native app)` });
        return {
          ok: true,
          expiresAt: grant.expiresAt,
          remainingMs: Math.max(0, grant.expiresAt - Date.now()),
          notified,
          unreachable,
        };
      },
      onNativeLock: async (deviceName) => {
        const locked = await lockMeshDevices();
        this.opts.onEvent?.({ kind: "locked", device: deviceName, detail: "locked all devices (native app)" });
        return locked;
      },
      onEvent: (ev) => this.opts.onEvent?.({ kind: `passkey.${ev.kind}`, detail: ev.detail, device: ev.device }),
    });

    const handler = (req: IncomingMessage, res: ServerResponse) => {
      void this.handleRequest(req, res).catch((e) => sendJson(res, 500, { error: (e as Error).message }));
    };
    this.requestHandler = handler;
    this.server = tls ? createTlsServer({ cert: tls.cert, key: tls.key }, handler) : createServer(handler);
  }

  get url(): string {
    return this._url;
  }

  get urls(): string[] {
    return [...this._urls];
  }

  get lanUrl(): string | null {
    return this._lanUrl;
  }

  get port(): number {
    return this._port;
  }

  private async bindFreePort(srv: Server, host: string, preferred: number | undefined, exclude: Set<number>): Promise<number> {
    const candidates: number[] = [];
    const add = (p: number) => {
      if (p >= 0 && !exclude.has(p) && !candidates.includes(p)) candidates.push(p);
    };
    if (preferred && preferred >= 1024 && preferred <= 65535) add(preferred);
    for (let p = DEFAULT_MESH_PORT; p <= DEFAULT_MESH_PORT + 30; p++) add(p);
    add(0);

    let lastErr: unknown;
    for (const candidate of candidates) {
      if (candidate !== 0 && (await isPortBusy(candidate, host))) continue;
      try {
        await listenOnce(srv, candidate, host);
        const addr = srv.address();
        return typeof addr === "object" && addr ? addr.port : candidate;
      } catch (err) {
        lastErr = err;
        if ((err as NodeJS.ErrnoException).code !== "EADDRINUSE") throw err;
      }
    }
    throw lastErr ?? new Error("Could not bind any local port for the trusted devices mesh.");
  }

  async listen(): Promise<string> {
    const net = detectNetworkInfo();
    const st = loadMeshState();
    const host =
      this.opts.host ??
      (this.tailnetOnly && net.tailnetIp
        ? net.tailnetIp
        : "0.0.0.0");

    if (this.opts.port !== undefined) {
      await listenOnce(this.server, this.opts.port, host);
      const addr = this.server.address();
      this._port = typeof addr === "object" && addr ? addr.port : this.opts.port;
    } else {
      this._port = await this.bindFreePort(this.server, host, st.preferredPort, new Set());
    }

    // When primary uses Tailscale HTTPS cert, also open a companion local/LAN/overlay HTTP listener
    // (still 100% Ed25519-authenticated & hush/mesh-box/v1 E2E-encrypted!) so LAN, ZeroTier,
    // WireGuard, Twingate, and local reverse-proxy tunnels (cloudflared/ngrok) work seamlessly
    // even if Tailscale is turned off!
    if (this.tlsActive && !this.tailnetOnly && !this.opts.host) {
      const companion = createServer(this.requestHandler);
      try {
        this._lanPort = await this.bindFreePort(companion, "0.0.0.0", st.preferredLanPort, new Set([this._port]));
        this.lanServer = companion;
      } catch {
        companion.close();
        this._lanPort = 0;
      }
    }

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

    // Assemble ALL reachable endpoints: Tailnet + LAN + ZeroTier/WireGuard overlays + optional custom HTTPS tunnel.
    const endpoints: string[] = [];
    const addUrl = (u: string | null | undefined) => {
      if (u && !endpoints.includes(u)) endpoints.push(u);
    };
    addUrl(this._url);

    const httpPort = this.lanServer ? this._lanPort : !this.tlsActive ? this._port : 0;
    if (!this.tailnetOnly && httpPort > 0 && !this.opts.host) {
      for (const ip of net.lanIps.slice(0, 4)) {
        addUrl(`http://${ip}:${httpPort}`);
      }
      this._lanUrl = net.lanIp ? `http://${net.lanIp}:${httpPort}` : `http://127.0.0.1:${httpPort}`;
    } else if (!this.tlsActive) {
      this._lanUrl = this._url;
    }
    if (this.tunnelUrl) addUrl(this.tunnelUrl);
    this._urls = endpoints;

    const webAuthnHost = this.tlsActive && net.tailnetDns ? net.tailnetDns : "localhost";
    const webAuthnOrigin = `${this.tlsActive ? "https" : "http"}://${webAuthnHost}:${this._port}`;
    (this.hub as unknown as { origin: string; rpId: string }).origin = webAuthnOrigin;
    (this.hub as unknown as { origin: string; rpId: string }).rpId = webAuthnHost;
    setActiveWebAuthnHub(this.hub);

    saveMeshState({
      ...st,
      serverUrl: this._url,
      serverUrls: this._urls,
      serverPid: process.pid,
      ...(this.opts.port === undefined && this._port > 0 ? { preferredPort: this._port } : {}),
      ...(this._lanPort > 0 ? { preferredLanPort: this._lanPort } : {}),
    });

    if (this.opts.enableControl) {
      await this.startControlBridge();
    }
    return this._url;
  }

  /** Announce all live endpoints (Tailnet, LAN, ZeroTier/WireGuard, tunnel) to every paired peer. */
  async announceToPeers(timeoutMs = 3000): Promise<{ announced: string[]; unreachable: string[] }> {
    if (!this._url) return { announced: [], unreachable: [] };
    let signer: Signer;
    try {
      signer = meshSigner();
    } catch {
      return { announced: [], unreachable: [] };
    }
    const announced: string[] = [];
    const unreachable: string[] = [];
    const peers = loadTrustedDevices();
    await Promise.all(
      peers.map(async (peer) => {
        if (!peerAllUrls(peer).length) return;
        try {
          const res = await meshFetchPeer<{ ok?: boolean; url?: string; urls?: string[] }>(peer, "POST", "/mesh/announce", {
            signer,
            body: { url: this._url, urls: this._urls },
            timeoutMs,
          });
          if (res.status === 200 && res.data.ok) {
            announced.push(peer.name);
            const learned = validatedPeerAnnounceUrls(res.data.url, res.data.urls, peer, peer.scope === "tailnet" ? "tailnet" : "lan");
            if (learned) {
              const mergedUrls = [...new Set([res.usedUrl, ...learned.urls])];
              saveTrustedDevice({ ...peer, url: res.usedUrl, urls: mergedUrls, lastSeen: new Date().toISOString() });
            }
          } else {
            unreachable.push(peer.name);
          }
        } catch {
          unreachable.push(peer.name);
        }
      }),
    );
    return { announced, unreachable };
  }

  private async startControlBridge(): Promise<void> {
    if (this.controlServer) return;
    this.controlToken = randomBytes(32).toString("base64url");
    const srv = createServer((req, res) => {
      void this.handleControlRequest(req, res).catch((e) => sendJson(res, 500, { error: (e as Error).message }));
    });
    await listenOnce(srv, 0, "127.0.0.1");
    const addr = srv.address();
    const controlPort = typeof addr === "object" && addr ? addr.port : 0;
    this.controlServer = srv;
    writeOwnerFile(
      meshControlFile(),
      JSON.stringify(
        {
          pid: process.pid,
          port: controlPort,
          token: this.controlToken,
          meshUrl: this._url,
          scope: this.scope,
          tlsActive: this.tlsActive,
          name: this.name,
        },
        null,
        2,
      ) + "\n",
    );
  }

  private async handleControlRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.headers.origin) {
      sendJson(res, 403, { error: "browser origins are refused" });
      return;
    }
    const auth = req.headers.authorization ?? "";
    if (!auth.startsWith("Bearer ") || !safeEqual(auth.slice(7), this.controlToken)) {
      sendJson(res, 401, { error: "unauthorized" });
      return;
    }
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;

    if (req.method === "GET" && pathname === "/status") {
      sendJson(res, 200, {
        ok: true,
        pid: process.pid,
        meshUrl: this._url,
        meshUrls: this._urls,
        lanUrl: this._lanUrl,
        port: this._port,
        scope: this.scope,
        tlsActive: this.tlsActive,
        tailnetOnly: this.tailnetOnly,
        name: this.name,
        pairing: this.currentPairing(),
      });
      return;
    }

    if (req.method === "POST" && pathname === "/pair") {
      const bodyText = await readHttpBody(req);
      let ttlMs = 300_000;
      if (bodyText) {
        try {
          const parsed = parseJson(bodyText) as { ttlMs?: unknown };
          if (typeof parsed.ttlMs === "number") ttlMs = parsed.ttlMs;
        } catch {
          sendJson(res, 400, { error: "invalid JSON" });
          return;
        }
      }
      const session = this.startPairing({ ttlMs });
      sendJson(res, 200, session);
      return;
    }

    if (req.method === "POST" && pathname === "/pair-stop") {
      this.stopPairing();
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === "GET" && pathname === "/wait-join") {
      const ttlMs = Math.min(Math.max(1000, Number(url.searchParams.get("ttlMs") ?? 300_000)), 900_000);
      await new Promise<void>((resolve) => {
        let done = false;
        const finish = (deviceName: string | null, timeout = false) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          this.joinWaiters.delete(onJoin);
          if (!res.writableEnded) {
            sendJson(res, 200, deviceName ? { ok: true, device: deviceName } : { ok: false, timeout });
          }
          resolve();
        };
        const onJoin = (deviceName: string | null) => finish(deviceName, false);
        const timer = setTimeout(() => finish(null, true), ttlMs);
        timer.unref?.();
        this.joinWaiters.add(onJoin);
        req.on("close", () => {
          if (!done) {
            done = true;
            clearTimeout(timer);
            this.joinWaiters.delete(onJoin);
            resolve();
          }
        });
      });
      return;
    }

    if (req.method === "GET" && pathname === "/wait-phone") {
      const token = url.searchParams.get("token") ?? "";
      if (!token) {
        sendJson(res, 400, { error: "missing token" });
        return;
      }
      const ac = new AbortController();
      req.on("close", () => ac.abort());
      const device = await this.hub.waitForPairing(token, ac.signal);
      if (!res.writableEnded) {
        sendJson(res, 200, device ? { ok: true, device } : { ok: false });
      }
      return;
    }

    sendJson(res, 404, { error: "not found" });
  }

  startPairing(opts: { ttlMs?: number } = {}): MeshPairingSession {
    if (!this._url) throw new ValidationError("Mesh server is not listening yet.");
    const id = requireIdentity();
    const signer = meshSigner(id);
    const xpk = encodePub(meshTransportKey(id).pub);
    const ttlMs = Math.min(Math.max(30_000, opts.ttlMs ?? 300_000), 900_000);
    const secret = randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + ttlMs;
    const extraUrls = this._urls.filter((u) => u !== this._url);
    const computerCode = encodePairingCode({
      u: this._url,
      ...(extraUrls.length ? { us: extraUrls } : {}),
      s: secret,
      k: encodeSpk(signer.spk),
      x: xpk,
      n: this.name,
      sc: this.scope,
    });
    const computerCommand = `hush devices join ${computerCode}`;

    const phone = this.hub.createPairing({ defaultName: `${this.name}-phone`, ttlMs });
    // Include the LAN companion endpoint in the URL hash fragment (never sent to servers)
    // so the native Hush Android app can pair over plain Wi-Fi LAN OR Tailscale HTTPS from one QR code,
    // while browsers ignore `&lan=...` and keep using the primary HTTPS URL cleanly.
    const lanHint =
      !this.tailnetOnly && this._lanUrl && this._lanUrl !== this.hub.origin && !this._lanUrl.includes("127.0.0.1")
        ? `&lan=${encodeURIComponent(this._lanUrl)}`
        : "";
    const phoneUrl = `${phone.url}${lanHint}`;
    const phoneNeedsHttps = !this.tlsActive;
    const phoneQrDataUri = qrToSvgDataUri(phoneUrl);

    this.pairing = {
      secret,
      expiresAt,
      failedAttempts: 0,
      phoneToken: phone.token,
      phoneUrl,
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
    for (const w of this.joinWaiters) w(null);
    this.joinWaiters.clear();
    this.hub.close();
    setActiveWebAuthnHub(null);
    if (this.controlServer) {
      const ctrl = this.controlServer as Server & { closeAllConnections?: () => void };
      this.controlServer = null;
      ctrl.closeAllConnections?.();
      await new Promise<void>((resolve) => ctrl.close(() => resolve()));
      try {
        const raw = readJsonFile<{ pid?: number }>(meshControlFile(), {});
        if (raw.pid === process.pid) unlinkSync(meshControlFile());
      } catch { /* already gone */ }
    }
    if (this.lanServer) {
      const lanSrv = this.lanServer as Server & { closeAllConnections?: () => void };
      this.lanServer = null;
      lanSrv.closeAllConnections?.();
      await new Promise<void>((resolve) => lanSrv.close(() => resolve()));
    }
    const st = loadMeshState();
    if (st.serverPid === process.pid) {
      const { serverPid: _p, serverUrl: _u, serverUrls: _us, ...rest } = st;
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

    // Fast reachability probe used by multi-endpoint auto-failover (zero identity/secret disclosure).
    if (req.method === "GET" && pathname === "/mesh/health") {
      sendJson(res, 200, { ok: true, v: 1 });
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
      const joinUrlsRaw = Array.isArray(payload.urls) ? payload.urls : [];
      const hmac = typeof payload.hmac === "string" ? payload.hmac : "";
      const popSig = typeof payload.popSig === "string" ? payload.popSig : "";

      if (!name || !spk || !xpk || !pk || !hmac || !popSig || joinNonce.length < 16) {
        sendJson(res, 400, { error: "incomplete pairing payload" });
        return;
      }
      const allowJoinTunnel = this.scope === "tunnel" || Boolean(this.tunnelUrl);
      const validatedJoinUrls: string[] = [];
      let joinerSpkBuf: Buffer;
      try {
        joinerSpkBuf = decodeSpk(spk);
        decodePub(xpk);
        if (joinUrl) {
          const checked = assertPeerUrl(joinUrl, { allowTunnel: allowJoinTunnel });
          validatedJoinUrls.push(checked.url);
        }
        for (const item of joinUrlsRaw) {
          if (typeof item !== "string" || !item.trim()) continue;
          try {
            const checked = assertPeerUrl(item, { allowTunnel: allowJoinTunnel });
            if (!validatedJoinUrls.includes(checked.url)) validatedJoinUrls.push(checked.url);
          } catch { /* ignore invalid extra URL */ }
        }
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

      const peerScope: PeerScope = this.tailnetOnly
        ? "tailnet"
        : allowJoinTunnel && validatedJoinUrls.some((u) => endpointCategory(u) === "tunnel")
          ? "tunnel"
          : this.scope === "auto" || validatedJoinUrls.length > 1
            ? "auto"
            : ipScope === "tailnet"
              ? "tailnet"
              : "lan";
      const now = new Date().toISOString();
      const saved = saveTrustedDevice({
        id: meshDeviceId(spk),
        name,
        spk,
        xpk,
        pk,
        url: validatedJoinUrls[0] ?? joinUrl,
        ...(validatedJoinUrls.length ? { urls: validatedJoinUrls } : {}),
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
      for (const w of this.joinWaiters) w(saved.name);
      this.joinWaiters.clear();
      sendJson(res, 200, {
        hostName: this.name,
        hostSpk: selfSpk,
        hostXpk: selfXpk,
        hostPk,
        hostUrl: this._url,
        hostUrls: this._urls,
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
      if (this.tailnetOnly && auth.device.scope === "tailnet" && ipScope === "lan") {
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
      const fp = globalVaultFingerprint();
      sendJson(res, 200, {
        ok: true,
        name: this.name,
        spk: selfSpk,
        xpk: selfXpk,
        scope: this.scope,
        unlocked: valid,
        urls: this._urls,
        vaultId: fp.vaultId,
        vaultHash: fp.hash,
        keyCount: fp.keyCount,
      });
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

    // -------------------------------------------------------- POST /mesh/announce
    if (req.method === "POST" && pathname === "/mesh/announce") {
      let payload: { url?: unknown; urls?: unknown };
      try {
        payload = bodyText ? (parseJson(bodyText) as { url?: unknown; urls?: unknown }) : {};
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return;
      }
      if (auth.device !== "self") {
        const learned = validatedPeerAnnounceUrls(payload.url, payload.urls, auth.device, ipScope, this.tailnetOnly);
        if (learned) {
          const nextScope: PeerScope =
            !this.tailnetOnly && auth.device.scope === "tailnet" && learned.urls.length > 1 ? "auto" : auth.device.scope;
          saveTrustedDevice({
            ...auth.device,
            scope: nextScope,
            url: learned.url,
            urls: learned.urls,
            lastSeen: new Date().toISOString(),
          });
          this.opts.onEvent?.({ kind: "announce", device: auth.device.name, detail: `updated peer URLs (${learned.urls.length})` });
        }
      }
      sendJson(res, 200, { ok: true, url: this._url, urls: this._urls });
      return;
    }

    // -------------------------------------------------------- POST /mesh/vault
    if (req.method === "POST" && pathname === "/mesh/vault") {
      let payload: { vaultJson?: unknown; box?: unknown; peerUrl?: unknown; peerUrls?: unknown };
      try {
        payload = parseJson(bodyText) as { vaultJson?: unknown; box?: unknown; peerUrl?: unknown; peerUrls?: unknown };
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
        const learned = validatedPeerAnnounceUrls(payload.peerUrl, payload.peerUrls, auth.device, ipScope, this.tailnetOnly);
        const nextScope: PeerScope =
          !this.tailnetOnly && auth.device.scope === "tailnet" && learned && learned.urls.length > 1 ? "auto" : auth.device.scope;
        saveTrustedDevice({
          ...auth.device,
          scope: nextScope,
          ...(learned ? { url: learned.url, urls: learned.urls } : {}),
          lastSeen: new Date().toISOString(),
          lastSync: new Date().toISOString(),
        });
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
      if (this.tailnetOnly && auth.device !== "self" && auth.device.scope === "tailnet" && grant.scope !== "tailnet") {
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
  opts: { name?: string; localUrl?: string; localUrls?: string[] } = {},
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
  const allowTunnel = parsed.sc === "tunnel";
  const id = requireIdentity();
  const signer = meshSigner(id);
  const myX = meshTransportKey(id);
  const mySpk = encodeSpk(signer.spk);
  const myXpk = encodePub(myX.pub);
  const myPk = preferredVaultPubKey(id);
  const myName = (opts.name ?? defaultDeviceName()).trim().slice(0, 64);
  const stNow = loadMeshState();
  const myUrl = opts.localUrl ? assertPeerUrl(opts.localUrl, { allowTunnel }).url : (stNow.serverUrl ?? "");
  const myUrls: string[] = [];
  if (myUrl) myUrls.push(myUrl);
  for (const extra of opts.localUrls ?? stNow.serverUrls ?? []) {
    if (typeof extra !== "string" || !extra.trim()) continue;
    try {
      const checked = assertPeerUrl(extra, { allowTunnel });
      if (!myUrls.includes(checked.url)) myUrls.push(checked.url);
    } catch { /* ignore invalid extra URL */ }
  }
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

  // Pick the best reachable endpoint from the pairing code (Tailnet if both have TS; LAN first if TS is off!).
  const candidateUrls = [parsed.u, ...(parsed.us ?? [])];
  const targetUrl = await pickReachableUrl(candidateUrls, { allowTunnel, probeTimeoutMs: 1800 });

  const { status, data } = await meshFetchJson<{
    error?: string;
    hostName?: string;
    hostSpk?: string;
    hostXpk?: string;
    hostPk?: string;
    hostUrl?: string;
    hostUrls?: string[];
    scope?: PeerScope;
    vaultBox?: MeshBox;
    vaultJson?: string;
    safetyCode?: string;
    hmac?: string;
    sig?: string;
    grant?: MeshUnlockGrant;
  }>(targetUrl, "POST", "/mesh/join", {
    body: {
      joinNonce,
      name: myName,
      spk: mySpk,
      xpk: myXpk,
      pk: myPk,
      url: myUrl,
      ...(myUrls.length ? { urls: myUrls } : {}),
      hmac,
      popSig,
    },
    timeoutMs: 125_000,
    allowTunnel,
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
  const hostUrls: string[] = [targetUrl];
  for (const rawHostUrl of [data.hostUrl, ...(Array.isArray(data.hostUrls) ? data.hostUrls : []), ...candidateUrls]) {
    if (typeof rawHostUrl !== "string" || !rawHostUrl.trim()) continue;
    try {
      const checked = assertPeerUrl(rawHostUrl, { allowTunnel });
      if (!hostUrls.includes(checked.url)) hostUrls.push(checked.url);
    } catch { /* skip invalid fallback URL */ }
  }
  const hostUrl = targetUrl;
  const resolvedScope: PeerScope = isValidPeerScope(data.scope) ? data.scope : parsed.sc;
  const now = new Date().toISOString();
  const device = saveTrustedDevice({
    id: meshDeviceId(data.hostSpk),
    name: hostName,
    spk: data.hostSpk,
    ...(hostXpk ? { xpk: hostXpk } : {}),
    pk: data.hostPk,
    url: hostUrl,
    urls: hostUrls,
    scope: resolvedScope,
    pairedAt: now,
    lastSeen: now,
    lastSync: now,
    vaultRecipient: Object.values(incomingVault.recipients).find((r) => r.pk === data.hostPk)?.name,
  });

  const merged = mergeIncomingGlobalVault(id, incomingVault);

  if (merged.addedKeys > 0 && merged.merged.data.id === incomingVault.id) {
    const pushBody = {
      ...(hostXpk
        ? { box: sealMeshEnvelope(JSON.stringify(merged.merged.data), hostXpk, `vault-post:${data.hostSpk}`) }
        : { vaultJson: JSON.stringify(merged.merged.data) }),
      ...(myUrl ? { peerUrl: myUrl } : {}),
      ...(myUrls.length ? { peerUrls: myUrls } : {}),
    };
    await meshFetchJson(hostUrl, "POST", "/mesh/vault", {
      signer,
      body: pushBody,
      timeoutMs: 8000,
      allowTunnel,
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
  const ctrl = await probeLocalMeshControl(400).catch(() => null);
  const stLocal = loadMeshState();
  const myLiveUrl = ctrl?.meshUrl ?? stLocal.serverUrl ?? "";
  const myLiveUrls = ctrl?.meshUrls?.length ? ctrl.meshUrls : stLocal.serverUrls ?? (myLiveUrl ? [myLiveUrl] : []);

  const summary: MeshSyncSummary = { synced: [], skipped: [], addedKeys: 0, updatedKeys: 0, conflicts: 0, errors: [], details: [] };

  for (const peer of targets) {
    if (!peerAllUrls(peer).length) {
      summary.skipped.push(peer.name);
      summary.details.push({
        device: peer.name,
        status: "needs-url",
        addedKeys: 0,
        updatedKeys: 0,
        nextStep: `Run \`hush devices sync\` on ${peer.name} once so it shares its live address with this machine.`,
      });
      continue;
    }
    try {
      // Snapshot mesh-base before the network GET; if another process advances
      // mesh-base while GET is in flight, re-fetch once so 3-way merge never
      // treats a stale peer snapshot as a deletion of a newly added key.
      let baseBefore = meshBaseHash();
      let got = await meshFetchPeer<{ vaultJson?: string; box?: MeshBox; error?: string }>(peer, "GET", "/mesh/vault", {
        signer,
        timeoutMs,
      });
      if (got.status === 200 && meshBaseHash() !== baseBefore) {
        baseBefore = meshBaseHash();
        got = await meshFetchJson<{ vaultJson?: string; box?: MeshBox; error?: string }>(got.usedUrl, "GET", "/mesh/vault", {
          signer,
          timeoutMs,
          allowTunnel: peer.scope === "tunnel",
        }).then((r) => ({ ...r, usedUrl: got.usedUrl }));
      }
      if (got.status !== 200 || (!got.data.box && !got.data.vaultJson)) {
        const errText = got.data.error ?? `HTTP ${got.status}`;
        summary.errors.push({ device: peer.name, error: errText });
        summary.details.push({
          device: peer.name,
          status: "error",
          via: endpointCategory(got.usedUrl),
          addedKeys: 0,
          updatedKeys: 0,
          error: errText,
          nextStep: `Check \`hush devices\` on ${peer.name} — if this device was removed there, re-pair with \`hush devices pair\`.`,
        });
        continue;
      }
      const rawJson = got.data.box ? openMeshEnvelope(got.data.box, myX, `vault-get:${mySpk}`) : got.data.vaultJson!;
      const incoming = parseJson(rawJson) as VaultFile;
      const localMerge = mergeIncomingGlobalVault(id, incoming);
      summary.addedKeys += localMerge.addedKeys;
      summary.updatedKeys += localMerge.updatedKeys;
      summary.conflicts += localMerge.conflicts;

      const mergedStr = JSON.stringify(localMerge.merged.data);
      const pushBody = {
        ...(peer.xpk
          ? { box: sealMeshEnvelope(mergedStr, peer.xpk, `vault-post:${peer.spk}`) }
          : { vaultJson: mergedStr }),
        ...(myLiveUrl ? { peerUrl: myLiveUrl } : {}),
        ...(myLiveUrls.length ? { peerUrls: myLiveUrls } : {}),
      };
      const pushed = await meshFetchJson<{ error?: string; addedKeys?: number; updatedKeys?: number }>(got.usedUrl, "POST", "/mesh/vault", {
        signer,
        body: pushBody,
        timeoutMs,
        allowTunnel: peer.scope === "tunnel",
      });
      if (pushed.status !== 200) {
        const errText = pushed.data.error ?? `push HTTP ${pushed.status}`;
        summary.errors.push({ device: peer.name, error: errText });
        summary.details.push({
          device: peer.name,
          status: "error",
          via: endpointCategory(got.usedUrl),
          addedKeys: localMerge.addedKeys,
          updatedKeys: localMerge.updatedKeys,
          error: errText,
        });
        continue;
      }

      const now = new Date().toISOString();
      const freshPeer = loadTrustedDevices().find((d) => d.id === peer.id) ?? peer;
      const allUrls = [...new Set([got.usedUrl, ...peerAllUrls(freshPeer)])];
      saveTrustedDevice({ ...freshPeer, url: got.usedUrl, urls: allUrls, lastSeen: now, lastSync: now });
      summary.synced.push(peer.name);

      const remoteAdded = typeof pushed.data.addedKeys === "number" ? pushed.data.addedKeys : 0;
      const remoteUpdated = typeof pushed.data.updatedKeys === "number" ? pushed.data.updatedKeys : 0;
      const changed = localMerge.addedKeys + localMerge.updatedKeys + remoteAdded + remoteUpdated > 0;
      summary.details.push({
        device: peer.name,
        status: changed ? "synced" : "up-to-date",
        via: endpointCategory(got.usedUrl),
        addedKeys: localMerge.addedKeys,
        updatedKeys: localMerge.updatedKeys,
        remoteAddedKeys: remoteAdded,
        remoteUpdatedKeys: remoteUpdated,
        totalKeys: countVaultKeys(localMerge.merged.data),
      });
    } catch (e) {
      const msg = (e as Error).message;
      summary.errors.push({ device: peer.name, error: msg });
      summary.details.push({
        device: peer.name,
        status: "error",
        addedKeys: 0,
        updatedKeys: 0,
        error: msg,
        nextStep: `Make sure ${peer.name} is awake on the same Wi-Fi or Tailnet, or run \`hush devices serve --install\` on ${peer.name}.`,
      });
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
  const peers = loadTrustedDevices().filter((d) => peerAllUrls(d).length > 0);
  if (!peers.length) return Promise.resolve();
  return syncWithDevices({ timeoutMs: 4000 }).then(() => {}, () => {});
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
      if (!peerAllUrls(peer).length) return;
      try {
        const res = await meshFetchPeer<{ ok?: boolean }>(peer, "POST", "/mesh/unlock", {
          signer,
          body: { grant },
          timeoutMs: 4000,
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
          if (!peerAllUrls(peer).length) return;
          try {
            const res = await meshFetchPeer<{ ok?: boolean }>(peer, "POST", "/mesh/lock", {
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
      .filter((p) => peerAllUrls(p).length > 0)
      .map(async (peer) => {
        try {
          const r = await meshFetchPeer<{ grant?: MeshUnlockGrant | null; revoked?: string[] }>(
            peer,
            "GET",
            "/mesh/unlock",
            { signer, timeoutMs: 3500 },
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
  return loadTrustedDevices().some((d) => peerAllUrls(d).length > 0);
}

/** Forward a live approval prompt directly over LAN/Tailnet/overlay/tunnel (E2E encrypted) to a reachable trusted computer. */
export async function requestMeshPeerApproval(
  req: MeshPeerApprovalRequest,
  timeoutMs = 120_000,
  signal?: AbortSignal,
): Promise<MeshPeerApprovalOutcome | null> {
  if (signal?.aborted) return null;
  const peers = loadTrustedDevices().filter((d) => peerAllUrls(d).length > 0);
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
    if (signal?.aborted) return null;
    try {
      const body = peer.xpk
        ? { box: sealMeshEnvelope(JSON.stringify(req), peer.xpk, `approve-req:${peer.spk}`) }
        : req;
      const r = await meshFetchPeer<
        { box?: MeshBox } & Partial<MeshPeerApprovalOutcome> & { spk?: string; sig?: string; error?: string }
      >(peer, "POST", "/mesh/approve", {
        signer,
        body,
        timeoutMs: Math.min(Math.max(2000, timeoutMs), 120_000),
        signal,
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

// ------------------------------------------------------------------ local daemon control client

interface MeshControlInfo {
  pid: number;
  port: number;
  token: string;
  meshUrl: string;
  scope: PeerScope;
  tlsActive: boolean;
  name: string;
}

export interface LocalMeshControlStatus {
  ok: true;
  pid: number;
  meshUrl: string;
  meshUrls?: string[];
  lanUrl?: string | null;
  port: number;
  scope: PeerScope;
  tlsActive: boolean;
  tailnetOnly?: boolean;
  name: string;
  pairing: MeshPairingSession | null;
}

function readMeshControlInfo(): MeshControlInfo | null {
  const path = meshControlFile();
  if (!existsSync(path)) return null;
  const raw = readJsonFile<Partial<MeshControlInfo>>(path, {});
  if (
    typeof raw.pid !== "number" ||
    typeof raw.port !== "number" ||
    typeof raw.token !== "string" ||
    !raw.token ||
    typeof raw.meshUrl !== "string"
  ) {
    return null;
  }
  return raw as MeshControlInfo;
}

async function controlFetchJson<T>(
  info: MeshControlInfo,
  method: "GET" | "POST",
  path: string,
  opts: { body?: unknown; timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<{ status: number; data: T }> {
  const controller = new AbortController();
  const timeoutMs = opts.timeoutMs ?? 5000;
  const timer = timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null;
  timer?.unref?.();
  const onAbort = () => controller.abort();
  opts.signal?.addEventListener("abort", onAbort, { once: true });
  try {
    const bodyStr = opts.body === undefined ? "" : JSON.stringify(opts.body);
    const res = await fetch(`http://127.0.0.1:${info.port}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${info.token}`,
        ...(bodyStr ? { "content-type": "application/json" } : {}),
      },
      ...(bodyStr ? { body: bodyStr } : {}),
      signal: controller.signal,
    });
    const text = await res.text();
    const data = text ? (parseJson(text) as T) : ({} as T);
    return { status: res.status, data };
  } finally {
    if (timer) clearTimeout(timer);
    opts.signal?.removeEventListener("abort", onAbort);
  }
}

/** Probe whether a local `hush devices serve` daemon is live and answering on this machine. */
export async function probeLocalMeshControl(timeoutMs = 1200): Promise<LocalMeshControlStatus | null> {
  const info = readMeshControlInfo();
  if (!info) return null;
  try {
    const res = await controlFetchJson<LocalMeshControlStatus>(info, "GET", "/status", { timeoutMs });
    if (res.status === 200 && res.data.ok && typeof res.data.meshUrl === "string") {
      return res.data;
    }
    return null;
  } catch {
    return null;
  }
}

/** Poll until a freshly installed/restarted local mesh daemon becomes reachable, or return null on timeout. */
export async function waitForLocalMeshControl(timeoutMs = 5000): Promise<LocalMeshControlStatus | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const status = await probeLocalMeshControl(500);
    if (status) return status;
    await new Promise((r) => setTimeout(r, 150));
  }
  return null;
}

/** Open a pairing session on the already-running local mesh daemon. */
export async function requestLocalControlPairing(ttlMs = 300_000): Promise<MeshPairingSession | null> {
  const info = readMeshControlInfo();
  if (!info) return null;
  const res = await controlFetchJson<MeshPairingSession>(info, "POST", "/pair", { body: { ttlMs }, timeoutMs: 4000 });
  return res.status === 200 && res.data.active ? res.data : null;
}

/** Stop any active pairing session on the running local mesh daemon. */
export async function stopLocalControlPairing(): Promise<boolean> {
  const info = readMeshControlInfo();
  if (!info) return false;
  try {
    const res = await controlFetchJson<{ ok?: boolean }>(info, "POST", "/pair-stop", { timeoutMs: 2500 });
    return res.status === 200 && Boolean(res.data.ok);
  } catch {
    return false;
  }
}

/** Wait on the running local mesh daemon for another computer to complete `hush devices join`. */
export async function waitLocalControlJoin(ttlMs: number, signal?: AbortSignal): Promise<string | null> {
  const info = readMeshControlInfo();
  if (!info) return null;
  const res = await controlFetchJson<{ ok?: boolean; device?: string }>(info, "GET", `/wait-join?ttlMs=${Math.round(ttlMs)}`, {
    timeoutMs: ttlMs + 5000,
    signal,
  });
  return res.status === 200 && res.data.ok && res.data.device ? res.data.device : null;
}

/** Wait on the running local mesh daemon for a phone passkey registration to finish. */
export async function waitLocalControlPhone(token: string, signal?: AbortSignal): Promise<WebAuthnDevice | null> {
  const info = readMeshControlInfo();
  if (!info) return null;
  const res = await controlFetchJson<{ ok?: boolean; device?: WebAuthnDevice }>(
    info,
    "GET",
    `/wait-phone?token=${encodeURIComponent(token)}`,
    { timeoutMs: 310_000, signal },
  );
  return res.status === 200 && res.data.ok && res.data.device ? res.data.device : null;
}

/** Probe a single trusted peer for live reachability, active transport, and cryptographic vault sync parity. */
async function probePeerLiveStatus(
  peer: TrustedDevice,
  signer: Signer | null,
  localFp: { vaultId: string | null; hash: string; keyCount: number },
  timeoutMs = 1800,
): Promise<{ peer: TrustedDevice; live: PeerLiveStatus }> {
  if (!peerAllUrls(peer).length) {
    return {
      peer,
      live: {
        state: "needs-url",
        reason: "No network address recorded for this device yet",
        nextStep: `Run \`hush devices sync\` on ${peer.name} once so it shares its live address with this machine.`,
      },
    };
  }
  if (!signer) {
    return {
      peer,
      live: {
        state: "offline",
        reason: "Local hush identity not loaded",
        nextStep: "Run `hush id` to check your local identity.",
      },
    };
  }
  const started = Date.now();
  try {
    const res = await meshFetchPeer<{
      ok?: boolean;
      spk?: string;
      unlocked?: boolean;
      urls?: string[];
      vaultId?: string | null;
      vaultHash?: string;
      keyCount?: number;
    }>(peer, "GET", "/mesh/ping", { signer, timeoutMs });
    const latencyMs = Math.max(1, Date.now() - started);
    if (res.status !== 200 || !res.data.ok) {
      const errText = (res.data as { error?: string }).error ?? `HTTP ${res.status}`;
      return {
        peer,
        live: {
          state: "offline",
          via: endpointCategory(res.usedUrl),
          latencyMs,
          reason: errText,
          nextStep: `Check \`hush devices\` on ${peer.name} — if this computer was removed there, re-pair with \`hush devices pair\`.`,
        },
      };
    }

    let updatedPeer = loadTrustedDevices().find((d) => d.id === peer.id) ?? peer;
    const learned = validatedPeerAnnounceUrls(res.usedUrl, res.data.urls, updatedPeer, updatedPeer.scope === "tailnet" ? "tailnet" : "lan");
    if (learned) {
      const mergedUrls = [...new Set([res.usedUrl, ...learned.urls])];
      updatedPeer = saveTrustedDevice({ ...updatedPeer, url: res.usedUrl, urls: mergedUrls, lastSeen: new Date().toISOString() });
    }

    const via = endpointCategory(res.usedUrl);
    const remoteKeyCount = typeof res.data.keyCount === "number" ? res.data.keyCount : undefined;
    const remoteHash = typeof res.data.vaultHash === "string" ? res.data.vaultHash : undefined;
    const remoteVaultId = res.data.vaultId ?? null;
    const unlocked = Boolean(res.data.unlocked);

    // If peer is an older version without `vaultHash`, treat reachable + lastSync as synced.
    const inSync =
      remoteHash !== undefined
        ? remoteHash === localFp.hash && (remoteVaultId === localFp.vaultId || (localFp.keyCount === 0 && remoteKeyCount === 0))
        : Boolean(updatedPeer.lastSync);

    if (inSync) {
      return {
        peer: updatedPeer,
        live: {
          state: "synced",
          via,
          latencyMs,
          ...(remoteKeyCount !== undefined ? { remoteKeyCount } : {}),
          unlocked,
        },
      };
    }

    const diffHint =
      remoteKeyCount !== undefined
        ? `you have ${localFp.keyCount} key${localFp.keyCount === 1 ? "" : "s"}, ${peer.name} has ${remoteKeyCount}`
        : `vault contents differ from ${peer.name}`;
    return {
      peer: updatedPeer,
      live: {
        state: "out-of-sync",
        via,
        latencyMs,
        ...(remoteKeyCount !== undefined ? { remoteKeyCount } : {}),
        unlocked,
        reason: diffHint,
        nextStep: `Run \`hush devices sync\` (or click Sync keys) to merge changes with ${peer.name}.`,
      },
    };
  } catch (err) {
    return {
      peer,
      live: {
        state: "offline",
        reason: (err as Error).message,
        nextStep: `Make sure ${peer.name} is awake on Wi-Fi or Tailscale, or run \`hush devices serve --install\` on ${peer.name}.`,
      },
    };
  }
}

/** Unified snapshot for both `hush devices` and `GET /api/devices` in `hush ui`. */
export async function devicesOverview(
  activeServer?: DeviceMeshServer | null,
  opts: { checkPeers?: boolean } = {},
): Promise<{
  self: {
    name: string;
    tailnetDns: string | null;
    tailnetIp: string | null;
    lanIp: string | null;
    lanIps: string[];
    scope: PeerScope;
    tailnetOnly: boolean;
    biometryAvailable: boolean;
    biometryLabel: string;
    meshUrl: string | null;
    meshUrls: string[];
    lanUrl: string | null;
    tunnelUrl: string | null;
    serving: boolean;
    requireRemoteUnlock: boolean;
    notifyUrl: string | null;
    vault: { keyCount: number; setCount: number; hash: string };
  };
  computers: (TrustedDevice & { live?: PeerLiveStatus })[];
  passkeys: Pick<WebAuthnDevice, "id" | "name" | "kind" | "rpId" | "origin" | "pairedAt">[];
  unlock: {
    active: true;
    by: string;
    via: "biometry" | "passkey";
    scope: PeerScope;
    expiresAt: number;
    remainingMs: number;
  } | null;
  pairing: MeshPairingSession | null;
  guidance: string[];
}> {
  const net = detectNetworkInfo();
  const bio = biometryStatus();
  const st = loadMeshState();
  const rawComputers = loadTrustedDevices();
  const passkeys = loadWebAuthnDevices().map(({ id, name, kind, rpId, origin, pairedAt }) => ({
    id,
    name,
    ...(kind ? { kind } : {}),
    rpId,
    origin,
    pairedAt,
  }));
  const localFp = globalVaultFingerprint();
  const liveCtrl = activeServer ? null : await probeLocalMeshControl(500).catch(() => null);
  const serving = Boolean(activeServer?.url || liveCtrl?.meshUrl);

  let signer: Signer | null = null;
  try {
    signer = meshSigner();
  } catch {
    signer = null;
  }

  const computers: (TrustedDevice & { live?: PeerLiveStatus })[] =
    opts.checkPeers !== false && rawComputers.length > 0
      ? await Promise.all(
          rawComputers.map(async (c) => {
            const probed = await probePeerLiveStatus(c, signer, localFp, 4500);
            return { ...probed.peer, live: probed.live };
          }),
        )
      : rawComputers;

  const unlocked = await activeMeshUnlock({ pollPeers: computers.some((c) => peerAllUrls(c).length > 0) });

  const guidance: string[] = [];
  if (!serving && (computers.length > 0 || passkeys.length > 0)) {
    guidance.push("Background sync service is not running here — run `hush devices serve --install` so other devices can reach this machine.");
  }
  const outOfSync = computers.filter((c) => c.live?.state === "out-of-sync");
  if (outOfSync.length) {
    guidance.push(`Keys differ from ${outOfSync.map((c) => c.name).join(", ")} — run \`hush devices sync\` to merge.`);
  }
  const needsUrl = computers.filter((c) => c.live?.state === "needs-url");
  if (needsUrl.length) {
    guidance.push(`Run \`hush devices sync\` once on ${needsUrl.map((c) => c.name).join(", ")} so both machines share live endpoints.`);
  }
  const offline = computers.filter((c) => c.live?.state === "offline");
  if (offline.length) {
    guidance.push(`${offline.map((c) => c.name).join(", ")} offline — wake it on Wi-Fi or Tailscale (or run \`hush devices serve --install\` there).`);
  }
  if (!computers.length && !passkeys.length) {
    guidance.push("Pair another computer with `hush devices pair` (or a phone with `hush devices pair --phone`).");
  }

  return {
    self: {
      name: net.name,
      tailnetDns: net.tailnetDns,
      tailnetIp: net.tailnetIp,
      lanIp: net.lanIp,
      lanIps: net.lanIps,
      scope: activeServer?.scope ?? liveCtrl?.scope ?? (st.tunnelUrl ? "tunnel" : st.tailnetOnly && net.tailnetIp ? "tailnet" : net.scope),
      tailnetOnly: activeServer ? activeServer.tailnetOnly : Boolean(liveCtrl?.tailnetOnly ?? st.tailnetOnly),
      biometryAvailable: bio.available,
      biometryLabel: bio.kind === "none" ? "Biometry" : bio.kind,
      meshUrl: activeServer?.url || liveCtrl?.meshUrl || null,
      meshUrls: activeServer?.urls ?? liveCtrl?.meshUrls ?? [],
      lanUrl: activeServer?.lanUrl ?? liveCtrl?.lanUrl ?? null,
      tunnelUrl: st.tunnelUrl ?? null,
      serving,
      requireRemoteUnlock: Boolean(st.requireRemoteUnlock),
      notifyUrl: loadNotifyUrl() ?? null,
      vault: { keyCount: localFp.keyCount, setCount: localFp.setCount, hash: localFp.hash },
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
    pairing: activeServer?.currentPairing() ?? liveCtrl?.pairing ?? null,
    guidance,
  };
}
