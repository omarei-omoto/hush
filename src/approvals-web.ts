/**
 * Zero-app Mobile & Cross-Mac Biometric Approval Hub (WebAuthn / Passkey PWA).
 *
 * Lets a developer approve hush actions (or unlock a headless machine / Tailnet
 * broker) using Face ID on an iPhone, Fingerprint on an Android phone, or Touch
 * ID on another Mac — right in Safari or Chrome, with zero native mobile app
 * and zero runtime dependencies.
 *
 * Security invariants:
 *   - No secret value ever enters this module or leaves over SSE / webhooks.
 *   - Every "Allow once" or "Allow session" requires a fresh WebAuthn P-256
 *     ES256 signature with UP=1 AND UV=1 (biometric / device PIN verification),
 *     bound to the exact action, summary, detail, verification code, decision
 *     ("once" vs "session"), single-use 256-bit nonce, origin, and rpId.
 *   - Pairing requires an explicit user-run CLI command (`hush approvals pair
 *     --phone`) that mints a single-use 256-bit pairing token (5 min TTL)
 *     carried in the URL fragment (`#pair=...`, never logged in HTTP URLs).
 *   - Local IPC (`~/.hush/approvals-web.sock`, mode 0600) only submits pending
 *     requests to the running listener; it can never enroll devices or forge
 *     a WebAuthn signature.
 */
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { hostname, platform } from "node:os";
import { hushHome } from "./identity.ts";
import { parseJson } from "./json.ts";
import { restrictToOwner } from "./platform.ts";
import { writeFileAtomic } from "./vault-files.ts";
import {
  approvalChallenge,
  hashDeviceToken,
  loadWebAuthnDevices,
  matchWebAuthnDeviceByToken,
  saveWebAuthnDevice,
  updateWebAuthnSignCount,
  verifyNativeAssertion,
  verifyNativeRegistration,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
  webAuthnDevicesFor,
  type MobileApproverKind,
  type WebAuthnDevice,
} from "./webauthn.ts";

export interface WebAuthnApprovalRequest {
  action: string;
  summary: string;
  detail: string[];
  code: string;
  ttlSeconds: number | null;
  approverFor?: string;
}

export interface WebAuthnApprovalOutcome {
  decision: "once" | "session" | "deny" | "timeout";
  via: "biometry" | "none";
  device?: string;
  note?: string;
}

export interface WebAuthnHubEvent {
  kind: "paired" | "request" | "answered" | "rejected" | "notify-error";
  detail: string;
  device?: string;
}

export interface WebAuthnHubOptions {
  rpId: string;
  origin: string;
  hostName?: string;
  getUrls?: () => string[];
  getMeshStatus?: () => Promise<Record<string, unknown>>;
  onNativeUnlock?: (
    deviceName: string,
    ttlSeconds: number,
  ) => Promise<
    | { ok: true; expiresAt: number; remainingMs: number; notified: string[]; unreachable: string[] }
    | { ok: false; reason: string }
  >;
  onNativeLock?: (deviceName: string) => Promise<{ locked: true; notified: string[] }>;
  notifyUrl?: string;
  onEvent?: (e: WebAuthnHubEvent) => void;
}

interface PendingUnlockChallenge {
  id: string;
  deviceId: string;
  challenge: string;
  ttlSeconds: number;
  expires: number;
}

interface PendingPairing {
  token: string;
  challenge: string;
  userId: string;
  defaultName: string;
  forLogins: string[];
  expires: number;
  resolve?: (device: WebAuthnDevice | null) => void;
}

interface PendingApproval {
  id: string;
  action: string;
  summary: string;
  detail: string[];
  code: string;
  ttlSeconds: number | null;
  nonce: string;
  expires: number;
  challenges: { once: string; session?: string };
  allowedDeviceIds: Set<string>;
  timer: ReturnType<typeof setTimeout>;
  resolve: (outcome: WebAuthnApprovalOutcome) => void;
}

interface SseClient {
  res: ServerResponse;
  deviceId: string;
  heartbeat: ReturnType<typeof setInterval>;
}

const MAX_BODY = 64 * 1024;
const MAX_SSE_CLIENTS = 32;

const NOTIFY_FILE = () => join(hushHome(), "approvals-notify.json");
const BRIDGE_INFO_FILE = () => join(hushHome(), "approvals-web.json");
const BRIDGE_SOCKET_FILE = () => join(hushHome(), "approvals-web.sock");

export function checkNotifyUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`Not a valid notification URL: "${raw}"`);
  }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
    throw new Error("--notify-url must use https:// (plain http:// is allowed only for localhost)");
  }
  if (u.username || u.password) throw new Error("--notify-url must not embed credentials");
  return u.toString();
}

export function loadNotifyUrl(): string | undefined {
  const path = NOTIFY_FILE();
  if (!existsSync(path)) return undefined;
  try {
    const raw = parseJson(readFileSync(path, "utf8")) as { url?: unknown };
    return typeof raw?.url === "string" ? checkNotifyUrl(raw.url) : undefined;
  } catch {
    return undefined;
  }
}

export function saveNotifyUrl(url: string | null): void {
  const path = NOTIFY_FILE();
  if (!url) {
    if (existsSync(path)) unlinkSync(path);
    return;
  }
  const clean = checkNotifyUrl(url);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileAtomic(path, JSON.stringify({ url: clean }, null, 2) + "\n", 0o600);
  restrictToOwner(path);
}

const SEC_HEADERS: Record<string, string> = {
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { ...SEC_HEADERS, "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function bearerToken(req: IncomingMessage): string {
  const h = req.headers.authorization;
  if (typeof h !== "string") return "";
  const m = /^Bearer\s+(\S+)$/i.exec(h.trim());
  return m ? m[1] : "";
}

function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function writeSse(res: ServerResponse, event: string, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function publicPending(p: PendingApproval, hostName: string) {
  return {
    id: p.id,
    hostName,
    action: p.action,
    summary: p.summary,
    detail: p.detail,
    code: p.code,
    ttlSeconds: p.ttlSeconds,
    expires: p.expires,
    challenges: p.challenges,
  };
}

const isNativeKind = (kind?: MobileApproverKind): boolean => kind === "native-android" || kind === "native-ios";

// ------------------------------------------------------------------ WebAuthnHub

export class WebAuthnHub {
  readonly rpId: string;
  readonly origin: string;
  readonly hostName: string;
  private readonly getUrls?: () => string[];
  private readonly getMeshStatus?: () => Promise<Record<string, unknown>>;
  private readonly onNativeUnlock?: WebAuthnHubOptions["onNativeUnlock"];
  private readonly onNativeLock?: WebAuthnHubOptions["onNativeLock"];
  private readonly notifyUrl?: string;
  private readonly onEvent?: (e: WebAuthnHubEvent) => void;
  private readonly pairings = new Map<string, PendingPairing>();
  private readonly pending = new Map<string, PendingApproval>();
  private readonly unlockChallenges = new Map<string, PendingUnlockChallenge>();
  private readonly clients = new Set<SseClient>();

  constructor(opts: WebAuthnHubOptions) {
    this.rpId = opts.rpId;
    this.origin = opts.origin;
    this.hostName = opts.hostName ?? (hostname().replace(/\.local$/i, "").split(".")[0] || "this-device");
    this.getUrls = opts.getUrls;
    this.getMeshStatus = opts.getMeshStatus;
    this.onNativeUnlock = opts.onNativeUnlock;
    this.onNativeLock = opts.onNativeLock;
    this.notifyUrl = opts.notifyUrl ? checkNotifyUrl(opts.notifyUrl) : loadNotifyUrl();
    this.onEvent = opts.onEvent;
  }

  private advertisedUrls(): string[] {
    const raw = this.getUrls?.() ?? [];
    const list = raw.length ? [...raw] : [this.origin];
    if (!list.includes(this.origin)) list.unshift(this.origin);
    return [...new Set(list)];
  }

  connectedDeviceCount(approverFor?: string): number {
    const allowed = new Set(webAuthnDevicesFor(approverFor, this.rpId).map((d) => d.id));
    let count = 0;
    for (const c of this.clients) {
      if (allowed.has(c.deviceId)) count++;
    }
    return count;
  }

  hasDevices(approverFor?: string): boolean {
    return webAuthnDevicesFor(approverFor, this.rpId).length > 0;
  }

  hasDedicatedDevice(approverFor: string): boolean {
    return loadWebAuthnDevices().some((d) => d.rpId === this.rpId && d.for?.includes(approverFor));
  }

  createPairing(opts: { defaultName?: string; forLogins?: string[]; ttlMs?: number } = {}): {
    token: string;
    url: string;
    expires: number;
  } {
    const token = randomBytes(32).toString("base64url");
    const challenge = randomBytes(32).toString("base64url");
    const userId = randomBytes(16).toString("base64url");
    const expires = Date.now() + (opts.ttlMs ?? 300_000);
    const defaultName = opts.defaultName ?? `${hostname().split(".")[0]}-approver`;
    this.pairings.set(token, {
      token,
      challenge,
      userId,
      defaultName,
      forLogins: opts.forLogins ?? [],
      expires,
    });
    return { token, url: `${this.origin}/approve#pair=${token}`, expires };
  }

  waitForPairing(token: string, signal?: AbortSignal): Promise<WebAuthnDevice | null> {
    const entry = this.pairings.get(token);
    if (!entry) return Promise.resolve(null);
    return new Promise((resolve) => {
      const done = (dev: WebAuthnDevice | null) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(dev);
      };
      const onAbort = () => {
        this.pairings.delete(token);
        done(null);
      };
      const timer = setTimeout(() => {
        this.pairings.delete(token);
        done(null);
      }, Math.max(100, entry.expires - Date.now()));
      timer.unref?.();
      signal?.addEventListener("abort", onAbort, { once: true });
      entry.resolve = done;
    });
  }

  request(req: WebAuthnApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<WebAuthnApprovalOutcome> {
    const devices = webAuthnDevicesFor(req.approverFor, this.rpId);
    if (!devices.length) {
      return Promise.resolve({ decision: "deny", via: "none", note: "no paired phone/WebAuthn approver" });
    }
    if (signal?.aborted) {
      return Promise.resolve({ decision: "deny", via: "none", note: "approval request cancelled" });
    }
    const boundedMs = Math.min(Math.max(1000, Number.isFinite(timeoutMs) ? timeoutMs : 120_000), 600_000);
    const id = randomBytes(16).toString("hex");
    const nonce = randomBytes(32).toString("base64url");
    const expires = Date.now() + boundedMs;
    const challenges: { once: string; session?: string } = {
      once: approvalChallenge({
        id,
        action: req.action,
        summary: req.summary,
        detail: req.detail,
        code: req.code,
        decision: "once",
        nonce,
        expires,
      }),
      ...(req.ttlSeconds !== null
        ? {
            session: approvalChallenge({
              id,
              action: req.action,
              summary: req.summary,
              detail: req.detail,
              code: req.code,
              decision: "session",
              nonce,
              expires,
            }),
          }
        : {}),
    };
    const allowedDeviceIds = new Set(devices.map((d) => d.id));

    return new Promise((resolve) => {
      const finish = (outcome: WebAuthnApprovalOutcome) => {
        if (!this.pending.delete(id)) return;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        for (const c of this.clients) {
          if (allowedDeviceIds.has(c.deviceId)) writeSse(c.res, "resolved", { id, decision: outcome.decision });
        }
        resolve(outcome);
      };
      const onAbort = () => {
        finish({ decision: "deny", via: "none", note: "approval answered elsewhere or cancelled" });
      };
      const timer = setTimeout(() => {
        finish({ decision: "timeout", via: "none", note: "timed out waiting for phone/WebAuthn approval" });
      }, boundedMs);
      timer.unref?.();
      signal?.addEventListener("abort", onAbort, { once: true });

      const item: PendingApproval = {
        id,
        action: req.action,
        summary: req.summary,
        detail: req.detail,
        code: req.code,
        ttlSeconds: req.ttlSeconds,
        nonce,
        expires,
        challenges,
        allowedDeviceIds,
        timer,
        resolve: finish,
      };
      this.pending.set(id, item);
      this.onEvent?.({ kind: "request", detail: `${req.summary} [${req.code}]` });

      const payload = publicPending(item, this.hostName);
      for (const c of this.clients) {
        if (allowedDeviceIds.has(c.deviceId)) writeSse(c.res, "approval", payload);
      }
      if (this.notifyUrl) void this.sendPushPing(this.notifyUrl, item);
    });
  }

  private async sendPushPing(url: string, item: PendingApproval): Promise<void> {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "Title": `hush approval [${item.code}]`,
          "Click": `${this.origin}/approve`,
          "Priority": "high",
        },
        body: `${item.summary}\nCode: ${item.code}\nOpen: ${this.origin}/approve`,
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) this.onEvent?.({ kind: "notify-error", detail: `push webhook returned ${res.status}` });
    } catch (e) {
      this.onEvent?.({ kind: "notify-error", detail: `push webhook failed: ${(e as Error).message}` });
    }
  }

  private findPairing(token: string): PendingPairing | null {
    const now = Date.now();
    for (const [k, p] of this.pairings) {
      if (p.expires <= now) {
        this.pairings.delete(k);
        p.resolve?.(null);
      }
    }
    if (!token) return null;
    for (const p of this.pairings.values()) {
      if (safeEqual(p.token, token)) return p;
    }
    return null;
  }

  /** Handle `/approve` and `/approve/*`. Returns false for all other paths. */
  async handleHttp(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const url = new URL(req.url ?? "/", this.origin);
    const route = url.pathname;
    if (route !== "/approve" && !route.startsWith("/approve/")) return false;

    const originHeader = req.headers.origin;
    if (req.method === "POST" && originHeader && !safeEqual(originHeader, this.origin)) {
      sendJson(res, 403, { error: "origin mismatch" });
      return true;
    }

    if (route === "/approve" && req.method === "GET") {
      res.writeHead(200, {
        ...SEC_HEADERS,
        "content-type": "text/html; charset=utf-8",
        "content-security-policy":
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; manifest-src 'self'; img-src data:; frame-ancestors 'none'",
      });
      res.end(renderApprovalsPwa(this.rpId));
      return true;
    }

    if (route === "/approve/manifest.webmanifest" && req.method === "GET") {
      res.writeHead(200, { ...SEC_HEADERS, "content-type": "application/manifest+json; charset=utf-8" });
      res.end(
        JSON.stringify({
          name: "hush Approvals",
          short_name: "hush",
          start_url: "/approve",
          display: "standalone",
          background_color: "#0b0d12",
          theme_color: "#0b0d12",
        }),
      );
      return true;
    }

    if (route === "/approve/pair-info" && req.method === "POST") {
      let body: Record<string, unknown>;
      try {
        body = parseJson(await readBody(req));
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const token = typeof body?.token === "string" ? body.token : "";
      const pairing = this.findPairing(token);
      if (!pairing) {
        sendJson(res, 404, { error: "pairing link expired or already used" });
        return true;
      }
      sendJson(res, 200, {
        rpId: this.rpId,
        rpName: "hush",
        hostName: this.hostName,
        urls: this.advertisedUrls(),
        challenge: pairing.challenge,
        userId: pairing.userId,
        defaultName: pairing.defaultName,
        expires: pairing.expires,
      });
      return true;
    }

    if (route === "/approve/register-native" && req.method === "POST") {
      if (req.headers.origin) {
        sendJson(res, 403, { error: "native registration does not accept browser Origin headers" });
        return true;
      }
      let body: Record<string, unknown>;
      try {
        body = parseJson(await readBody(req));
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const token = typeof body?.token === "string" ? body.token : "";
      const pairing = this.findPairing(token);
      if (!pairing) {
        sendJson(res, 404, { error: "pairing link expired or already used" });
        return true;
      }
      const publicKey = typeof body.publicKey === "string" ? body.publicKey : "";
      const signature = typeof body.signature === "string" ? body.signature : "";
      const verified = verifyNativeRegistration({
        publicKey,
        signature,
        expectedChallenge: pairing.challenge,
        expectedRpId: this.rpId,
      });
      if (!verified.ok) {
        this.onEvent?.({ kind: "rejected", detail: `native registration rejected: ${verified.reason}` });
        sendJson(res, 400, { error: verified.reason });
        return true;
      }

      this.pairings.delete(pairing.token);
      const rawName = typeof body.name === "string" ? body.name.replace(/[^\w .@'-]/g, "").trim().slice(0, 40) : "";
      const deviceName = rawName || pairing.defaultName;
      const platformRaw = typeof body.platform === "string" ? body.platform.toLowerCase() : "android";
      const kind: MobileApproverKind = platformRaw === "ios" ? "native-ios" : "native-android";
      const credentialId = `native_${randomBytes(16).toString("base64url")}`;
      const deviceToken = randomBytes(32).toString("base64url");
      const device: WebAuthnDevice = {
        id: credentialId,
        name: deviceName,
        kind,
        rpId: this.rpId,
        origin: this.origin,
        publicKey: verified.publicKey,
        signCount: 0,
        tokenHash: hashDeviceToken(deviceToken),
        pairedAt: new Date().toISOString(),
        ...(pairing.forLogins.length ? { for: pairing.forLogins } : {}),
      };
      saveWebAuthnDevice(device);
      this.onEvent?.({
        kind: "paired",
        device: device.name,
        detail: `paired ${kind === "native-ios" ? "iOS" : "Android"} app (${device.id.slice(0, 14)}…)`,
      });
      pairing.resolve?.(device);
      sendJson(res, 200, {
        ok: true,
        credentialId: device.id,
        deviceName: device.name,
        deviceToken,
        rpId: this.rpId,
        hostName: this.hostName,
        urls: this.advertisedUrls(),
      });
      return true;
    }

    if (route === "/approve/register" && req.method === "POST") {
      let body: Record<string, unknown>;
      try {
        body = parseJson(await readBody(req));
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const token = typeof body?.token === "string" ? body.token : "";
      const pairing = this.findPairing(token);
      if (!pairing) {
        sendJson(res, 404, { error: "pairing link expired or already used" });
        return true;
      }
      const clientDataJSON = typeof body.clientDataJSON === "string" ? body.clientDataJSON : "";
      const attestationObject = typeof body.attestationObject === "string" ? body.attestationObject : "";
      const verified = verifyWebAuthnRegistration({
        clientDataJSON,
        attestationObject,
        expectedChallenge: pairing.challenge,
        expectedOrigin: this.origin,
        expectedRpId: this.rpId,
      });
      if (!verified.ok) {
        this.onEvent?.({ kind: "rejected", detail: `registration rejected: ${verified.reason}` });
        sendJson(res, 400, { error: verified.reason });
        return true;
      }

      // Single-use pairing token: consume only after valid attestation.
      this.pairings.delete(pairing.token);
      const rawName = typeof body.name === "string" ? body.name.replace(/[^\w .@'-]/g, "").trim().slice(0, 40) : "";
      const deviceName = rawName || pairing.defaultName;
      const deviceToken = randomBytes(32).toString("base64url");
      const device: WebAuthnDevice = {
        id: verified.credentialId,
        name: deviceName,
        rpId: this.rpId,
        origin: this.origin,
        publicKey: verified.publicKey,
        signCount: verified.signCount,
        ...(verified.aaguid ? { aaguid: verified.aaguid } : {}),
        tokenHash: hashDeviceToken(deviceToken),
        pairedAt: new Date().toISOString(),
        ...(pairing.forLogins.length ? { for: pairing.forLogins } : {}),
      };
      saveWebAuthnDevice(device);
      this.onEvent?.({ kind: "paired", device: device.name, detail: `paired passkey (${device.id.slice(0, 12)}…)` });
      pairing.resolve?.(device);
      sendJson(res, 200, {
        ok: true,
        credentialId: device.id,
        deviceName: device.name,
        deviceToken,
      });
      return true;
    }

    if (route === "/approve/events" && req.method === "GET") {
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device) {
        sendJson(res, 401, { error: "not paired on this device" });
        return true;
      }
      if (this.clients.size >= MAX_SSE_CLIENTS) {
        sendJson(res, 503, { error: "too many approval clients connected" });
        return true;
      }
      res.writeHead(200, {
        ...SEC_HEADERS,
        "content-type": "text/event-stream; charset=utf-8",
        "connection": "keep-alive",
      });
      res.flushHeaders?.();
      const heartbeat = setInterval(() => {
        if (!res.writableEnded && !res.destroyed) res.write(": ping\n\n");
      }, 25_000);
      heartbeat.unref?.();
      const client: SseClient = { res, deviceId: device.id, heartbeat };
      this.clients.add(client);
      const cleanup = () => {
        clearInterval(heartbeat);
        this.clients.delete(client);
      };
      req.on("close", cleanup);
      res.on("close", cleanup);

      writeSse(res, "hello", {
        deviceName: device.name,
        credentialId: device.id,
        rpId: this.rpId,
        hostName: this.hostName,
        urls: this.advertisedUrls(),
      });
      for (const item of this.pending.values()) {
        if (item.allowedDeviceIds.has(device.id) && item.expires > Date.now()) {
          writeSse(res, "approval", publicPending(item, this.hostName));
        }
      }
      return true;
    }

    if (route === "/approve/respond" && req.method === "POST") {
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device) {
        sendJson(res, 401, { error: "not paired on this device" });
        return true;
      }
      let body: Record<string, unknown>;
      try {
        body = parseJson(await readBody(req));
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const id = typeof body.id === "string" ? body.id : "";
      const decision = body.decision;
      const item = this.pending.get(id);
      if (!item || item.expires <= Date.now()) {
        sendJson(res, 404, { error: "approval request expired or already answered" });
        return true;
      }
      if (!item.allowedDeviceIds.has(device.id)) {
        sendJson(res, 403, { error: "this device is not authorized for that request" });
        return true;
      }
      if (decision === "deny") {
        this.onEvent?.({ kind: "answered", device: device.name, detail: "deny" });
        item.resolve({ decision: "deny", via: "biometry", device: device.name, note: `denied on ${device.name}` });
        sendJson(res, 200, { ok: true, decision: "deny" });
        return true;
      }
      if (decision !== "once" && decision !== "session") {
        sendJson(res, 400, { error: 'decision must be "once", "session", or "deny"' });
        return true;
      }
      const expectedChallenge = decision === "session" ? item.challenges.session : item.challenges.once;
      if (!expectedChallenge) {
        sendJson(res, 400, { error: "session grant is not offered for this request" });
        return true;
      }
      const credentialId = typeof body.credentialId === "string" ? body.credentialId : "";
      if (!safeEqual(credentialId, device.id)) {
        sendJson(res, 403, { error: "credentialId does not match paired device" });
        return true;
      }
      if (isNativeKind(device.kind)) {
        if (req.headers.origin) {
          sendJson(res, 403, { error: "native approval does not accept browser Origin headers" });
          return true;
        }
        const verified = verifyNativeAssertion({
          publicKey: device.publicKey,
          signature: typeof body.nativeSignature === "string" ? body.nativeSignature : "",
          expectedChallenge,
          expectedRpId: this.rpId,
        });
        if (!verified.ok) {
          this.onEvent?.({ kind: "rejected", device: device.name, detail: verified.reason });
          sendJson(res, 403, { error: verified.reason });
          return true;
        }
        const label = device.kind === "native-ios" ? "iOS Biometrics" : "Android Fingerprint";
        this.onEvent?.({ kind: "answered", device: device.name, detail: `${decision} (${label})` });
        item.resolve({
          decision,
          via: "biometry",
          device: device.name,
          note: `approved on ${device.name} (${label})`,
        });
        sendJson(res, 200, { ok: true, decision });
        return true;
      }
      const verified = verifyWebAuthnAssertion({
        clientDataJSON: typeof body.clientDataJSON === "string" ? body.clientDataJSON : "",
        authenticatorData: typeof body.authenticatorData === "string" ? body.authenticatorData : "",
        signature: typeof body.signature === "string" ? body.signature : "",
        expectedChallenge,
        expectedOrigin: this.origin,
        expectedRpId: this.rpId,
        credential: device,
        requireUv: true,
      });
      if (!verified.ok) {
        this.onEvent?.({ kind: "rejected", device: device.name, detail: verified.reason });
        sendJson(res, 403, { error: verified.reason });
        return true;
      }
      updateWebAuthnSignCount(device.id, verified.signCount);
      this.onEvent?.({ kind: "answered", device: device.name, detail: `${decision} (WebAuthn passkey)` });
      item.resolve({
        decision,
        via: "biometry",
        device: device.name,
        note: `approved on ${device.name} (WebAuthn passkey)`,
      });
      sendJson(res, 200, { ok: true, decision });
      return true;
    }

    if (route === "/approve/status" && req.method === "GET") {
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device) {
        sendJson(res, 401, { error: "not paired on this device" });
        return true;
      }
      const base = this.getMeshStatus ? await this.getMeshStatus() : {};
      sendJson(res, 200, {
        ok: true,
        hostName: this.hostName,
        rpId: this.rpId,
        deviceName: device.name,
        urls: this.advertisedUrls(),
        connectedPhones: this.connectedDeviceCount(),
        pendingCount: [...this.pending.values()].filter((p) => p.allowedDeviceIds.has(device.id) && p.expires > Date.now()).length,
        ...base,
      });
      return true;
    }

    if (route === "/approve/unlock/challenge" && req.method === "POST") {
      if (req.headers.origin) {
        sendJson(res, 403, { error: "browser Origin headers are refused" });
        return true;
      }
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device || !isNativeKind(device.kind)) {
        sendJson(res, 401, { error: "not paired as a native biometric approver" });
        return true;
      }
      if (!this.onNativeUnlock) {
        sendJson(res, 501, { error: "remote mesh unlock is not enabled on this listener" });
        return true;
      }
      let body: Record<string, unknown> = {};
      try {
        const raw = await readBody(req);
        if (raw.trim()) body = parseJson(raw);
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const reqTtl = typeof body.ttlSeconds === "number" ? body.ttlSeconds : 900;
      const ttlSeconds = Math.min(Math.max(60, Math.round(reqTtl)), 3600);
      const now = Date.now();
      for (const [k, v] of this.unlockChallenges) {
        if (v.expires <= now) this.unlockChallenges.delete(k);
      }
      while (this.unlockChallenges.size >= 16) {
        const oldest = this.unlockChallenges.keys().next().value;
        if (!oldest) break;
        this.unlockChallenges.delete(oldest);
      }
      const challengeId = randomBytes(16).toString("hex");
      const challenge = randomBytes(32).toString("base64url");
      const expires = now + 60_000;
      this.unlockChallenges.set(challengeId, { id: challengeId, deviceId: device.id, challenge, ttlSeconds, expires });
      sendJson(res, 200, { ok: true, challengeId, challenge, ttlSeconds, expires, rpId: this.rpId });
      return true;
    }

    if (route === "/approve/unlock" && req.method === "POST") {
      if (req.headers.origin) {
        sendJson(res, 403, { error: "browser Origin headers are refused" });
        return true;
      }
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device || !isNativeKind(device.kind)) {
        sendJson(res, 401, { error: "not paired as a native biometric approver" });
        return true;
      }
      if (!this.onNativeUnlock) {
        sendJson(res, 501, { error: "remote mesh unlock is not enabled on this listener" });
        return true;
      }
      let body: Record<string, unknown>;
      try {
        body = parseJson(await readBody(req));
      } catch {
        sendJson(res, 400, { error: "invalid JSON" });
        return true;
      }
      const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
      const credentialId = typeof body.credentialId === "string" ? body.credentialId : "";
      const entry = this.unlockChallenges.get(challengeId);
      if (!entry || entry.expires <= Date.now() || !safeEqual(entry.deviceId, device.id)) {
        this.unlockChallenges.delete(challengeId);
        sendJson(res, 404, { error: "unlock challenge expired or invalid" });
        return true;
      }
      if (!safeEqual(credentialId, device.id)) {
        sendJson(res, 403, { error: "credentialId does not match paired device" });
        return true;
      }
      // Single-use challenge: burn before verification attempt completes.
      this.unlockChallenges.delete(challengeId);
      const verified = verifyNativeAssertion({
        publicKey: device.publicKey,
        signature: typeof body.nativeSignature === "string" ? body.nativeSignature : "",
        expectedChallenge: `${entry.challenge}\n${entry.ttlSeconds}`,
        expectedRpId: this.rpId,
        domain: "hush/native-unlock/v1",
      });
      if (!verified.ok) {
        this.onEvent?.({ kind: "rejected", device: device.name, detail: `unlock rejected: ${verified.reason}` });
        sendJson(res, 403, { error: verified.reason });
        return true;
      }
      const result = await this.onNativeUnlock(device.name, entry.ttlSeconds);
      if (!result.ok) {
        sendJson(res, 400, { error: result.reason });
        return true;
      }
      this.onEvent?.({ kind: "answered", device: device.name, detail: `unlocked mesh for ${Math.round(entry.ttlSeconds / 60)}m` });
      sendJson(res, 200, result);
      return true;
    }

    if (route === "/approve/lock" && req.method === "POST") {
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device) {
        sendJson(res, 401, { error: "not paired on this device" });
        return true;
      }
      if (!this.onNativeLock) {
        sendJson(res, 501, { error: "remote mesh lock is not enabled on this listener" });
        return true;
      }
      const result = await this.onNativeLock(device.name);
      this.onEvent?.({ kind: "answered", device: device.name, detail: "locked all mesh devices" });
      sendJson(res, 200, { ok: true, ...result });
      return true;
    }

    if (route === "/approve/test" && req.method === "POST") {
      const device = matchWebAuthnDeviceByToken(bearerToken(req), this.rpId);
      if (!device) {
        sendJson(res, 401, { error: "not paired on this device" });
        return true;
      }
      const code = String(1000 + (randomBytes(2).readUInt16BE(0) % 9000));
      void this.request(
        {
          action: "test",
          summary: `Test fingerprint prompt from ${this.hostName}`,
          detail: [
            `Host:  ${this.hostName}`,
            `Device:  ${device.name}`,
            "Zero secrets touched — verifies instant biometric approval.",
          ],
          code,
          ttlSeconds: null,
        },
        45_000,
      );
      sendJson(res, 200, { ok: true, code });
      return true;
    }

    sendJson(res, 404, { error: "not found" });
    return true;
  }

  close(): void {
    for (const p of this.pairings.values()) p.resolve?.(null);
    this.pairings.clear();
    this.unlockChallenges.clear();
    for (const item of this.pending.values()) {
      clearTimeout(item.timer);
      item.resolve({ decision: "deny", via: "none", note: "approval hub stopped" });
    }
    this.pending.clear();
    for (const c of this.clients) {
      clearInterval(c.heartbeat);
      c.res.end();
    }
    this.clients.clear();
  }
}

// ------------------------------------------------------------------ Standalone Web Server

export function createWebAuthnServer(hub: WebAuthnHub, tls?: { cert: string; key: string }): Server {
  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const handled = await hub.handleHttp(req, res);
      if (!handled) {
        if ((req.url ?? "/") === "/") {
          res.writeHead(302, { ...SEC_HEADERS, location: "/approve" });
          res.end();
          return;
        }
        sendJson(res, 404, { error: "not found" });
      }
    } catch (e) {
      sendJson(res, 500, { error: (e as Error).message });
    }
  };
  return tls ? createTlsServer({ cert: tls.cert, key: tls.key }, handler) : createServer(handler);
}

// ------------------------------------------------------------------ In-Process Hub & Local IPC Bridge

let activeHub: WebAuthnHub | null = null;

export function setActiveWebAuthnHub(hub: WebAuthnHub | null): void {
  activeHub = hub;
}

interface BridgeInfo {
  pid: number;
  token: string;
  socketPath?: string;
  port?: number;
  rpId: string;
  origin: string;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function readBridgeInfo(): BridgeInfo | null {
  const path = BRIDGE_INFO_FILE();
  if (!existsSync(path)) return null;
  try {
    const raw = parseJson(readFileSync(path, "utf8")) as Partial<BridgeInfo>;
    if (
      typeof raw?.pid !== "number" ||
      typeof raw.token !== "string" ||
      typeof raw.rpId !== "string" ||
      typeof raw.origin !== "string"
    ) {
      return null;
    }
    if (!isPidAlive(raw.pid)) return null;
    if (raw.socketPath && !existsSync(raw.socketPath)) return null;
    return raw as BridgeInfo;
  } catch {
    return null;
  }
}

/**
 * Expose a local owner-only IPC socket so one-shot `hush run` / `hush mcp`
 * processes can send approval prompts to a running `hush approvals listen --web`
 * daemon. The daemon still requires a real phone/Mac WebAuthn signature.
 */
export async function startLocalWebAuthnBridge(hub: WebAuthnHub): Promise<{ close: () => Promise<void> }> {
  const token = randomBytes(32).toString("base64url");
  const server = createServer(async (req, res) => {
    try {
      if (req.method !== "POST" || req.url !== "/local/request") {
        sendJson(res, 404, { error: "not found" });
        return;
      }
      const got = String(req.headers["x-hush-local-token"] ?? "");
      if (!safeEqual(got, token)) {
        sendJson(res, 403, { error: "invalid local token" });
        return;
      }
      const body = parseJson(await readBody(req)) as Record<string, unknown>;
      const timeoutMs = Math.min(Math.max(1000, Number(body.timeoutMs ?? 120_000) || 120_000), 600_000);
      const ac = new AbortController();
      res.on("close", () => {
        if (!res.writableEnded) ac.abort();
      });
      const outcome = await hub.request(
        {
          action: String(body.action ?? "run"),
          summary: String(body.summary ?? ""),
          detail: Array.isArray(body.detail) ? body.detail.map(String) : [],
          code: String(body.code ?? ""),
          ttlSeconds: typeof body.ttlSeconds === "number" ? body.ttlSeconds : null,
          ...(typeof body.approverFor === "string" ? { approverFor: body.approverFor } : {}),
        },
        timeoutMs,
        ac.signal,
      );
      if (!res.writableEnded) sendJson(res, 200, outcome);
    } catch (e) {
      sendJson(res, 500, { error: (e as Error).message });
    }
  });

  const infoFile = BRIDGE_INFO_FILE();
  mkdirSync(dirname(infoFile), { recursive: true, mode: 0o700 });

  let socketPath: string | undefined;
  let port: number | undefined;
  if (platform() !== "win32") {
    socketPath = BRIDGE_SOCKET_FILE();
    if (existsSync(socketPath)) {
      try {
        unlinkSync(socketPath);
      } catch { /* ignore */ }
    }
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath!, () => resolve());
    });
    chmodSync(socketPath, 0o600);
  } else {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    port = typeof addr === "object" && addr ? addr.port : undefined;
  }

  const info: BridgeInfo = {
    pid: process.pid,
    token,
    ...(socketPath ? { socketPath } : {}),
    ...(port ? { port } : {}),
    rpId: hub.rpId,
    origin: hub.origin,
  };
  writeFileAtomic(infoFile, JSON.stringify(info, null, 2) + "\n", 0o600);
  restrictToOwner(infoFile);

  return {
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => {
          try {
            if (existsSync(infoFile)) unlinkSync(infoFile);
            if (socketPath && existsSync(socketPath)) unlinkSync(socketPath);
          } catch { /* ignore */ }
          resolve();
        });
      }),
  };
}

export function webAuthnApprovalAvailable(approverFor?: string): boolean {
  if (activeHub && activeHub.hasDevices(approverFor)) return true;
  const bridge = readBridgeInfo();
  if (bridge && webAuthnDevicesFor(approverFor, bridge.rpId).length > 0) return true;
  return false;
}

export function webAuthnHasDedicatedApprover(approverFor: string): boolean {
  if (activeHub && activeHub.hasDedicatedDevice(approverFor)) return true;
  const bridge = readBridgeInfo();
  if (bridge && loadWebAuthnDevices().some((d) => d.rpId === bridge.rpId && d.for?.includes(approverFor))) return true;
  return false;
}

export async function requestWebAuthnApproval(
  req: WebAuthnApprovalRequest,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<WebAuthnApprovalOutcome | null> {
  if (signal?.aborted) return null;
  if (activeHub && activeHub.hasDevices(req.approverFor)) {
    return activeHub.request(req, timeoutMs, signal);
  }
  const bridge = readBridgeInfo();
  if (!bridge || !webAuthnDevicesFor(req.approverFor, bridge.rpId).length) return null;

  const payload = JSON.stringify({ ...req, timeoutMs });
  return new Promise((resolve) => {
    let settled = false;
    const done = (out: WebAuthnApprovalOutcome | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      resolve(out);
    };
    const r = httpRequest(
      {
        ...(bridge.socketPath ? { socketPath: bridge.socketPath } : { host: "127.0.0.1", port: bridge.port }),
        path: "/local/request",
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(payload),
          "x-hush-local-token": bridge.token,
        },
        timeout: timeoutMs + 5000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          try {
            const parsed = parseJson(Buffer.concat(chunks).toString("utf8")) as WebAuthnApprovalOutcome;
            if (
              res.statusCode === 200 &&
              (parsed.decision === "once" ||
                parsed.decision === "session" ||
                parsed.decision === "deny" ||
                parsed.decision === "timeout")
            ) {
              done(parsed);
            } else {
              done({ decision: "deny", via: "none", note: "local WebAuthn approval listener refused request" });
            }
          } catch {
            done({ decision: "deny", via: "none", note: "invalid response from local WebAuthn listener" });
          }
        });
      },
    );
    const onAbort = () => {
      r.destroy();
      done(null);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    r.on("timeout", () => {
      r.destroy();
      done({ decision: "timeout", via: "none", note: "timed out waiting for phone/WebAuthn approval" });
    });
    r.on("error", () => done(null));
    r.end(payload);
  });
}

// ------------------------------------------------------------------ Self-Contained Mobile PWA

function renderApprovalsPwa(rpId: string): string {
  const safeRp = rpId.replace(/[<>&"']/g, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0b0d12" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <link rel="manifest" href="/approve/manifest.webmanifest" />
  <title>hush — Biometric Approvals</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0d12; --card: #141824; --border: #252c3f; --text: #edf1f7; --dim: #8c96ab; --ok: #22c55e; --accent: #38bdf8; --danger: #ef4444; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif; background: var(--bg); color: var(--text); min-height: 100dvh; padding: max(16px, env(safe-area-inset-top)) 16px max(24px, env(safe-area-inset-bottom)); }
    .wrap { max-width: 480px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; }
    .brand { font-weight: 700; font-size: 18px; letter-spacing: -0.02em; }
    .pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); color: var(--dim); }
    .pill.live { border-color: rgba(34,197,94,.45); color: #86efac; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 18px; margin-bottom: 14px; }
    .code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 30px; font-weight: 700; letter-spacing: 0.14em; color: var(--accent); margin: 4px 0 10px; }
    .summary { font-size: 16px; font-weight: 600; line-height: 1.35; margin-bottom: 10px; word-break: break-word; }
    .detail { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--dim); background: #0e111a; border: 1px solid var(--border); border-radius: 10px; padding: 10px; white-space: pre-wrap; word-break: break-word; margin-bottom: 14px; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; }
    button { flex: 1; min-width: 110px; font-size: 15px; font-weight: 600; padding: 13px 14px; border-radius: 12px; border: 1px solid transparent; cursor: pointer; color: #fff; }
    button.primary { background: #16a34a; }
    button.secondary { background: #0284c7; }
    button.danger { background: transparent; border-color: rgba(239,68,68,.5); color: #fca5a5; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    input { width: 100%; font-size: 16px; padding: 12px; border-radius: 10px; border: 1px solid var(--border); background: #0e111a; color: var(--text); margin: 8px 0 14px; }
    .muted { color: var(--dim); font-size: 13px; line-height: 1.45; }
    .err { color: #fca5a5; font-size: 13px; margin-top: 10px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">hush <span class="muted">${safeRp}</span></div>
      <div id="status" class="pill">connecting…</div>
    </header>
    <main id="app"></main>
  </div>
  <script>
    const STORE_KEY = "hush.webauthn." + location.origin;
    const app = document.getElementById("app");
    const statusEl = document.getElementById("status");
    const pending = new Map();

    const b64uToBytes = (s) => {
      const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    };
    const bytesToB64u = (buf) => {
      const bytes = new Uint8Array(buf);
      let s = "";
      for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
      return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
    };
    const loadCred = () => { try { return JSON.parse(localStorage.getItem(STORE_KEY) || "null"); } catch { return null; } };
    const saveCred = (c) => localStorage.setItem(STORE_KEY, JSON.stringify(c));
    const setStatus = (text, live) => { statusEl.textContent = text; statusEl.className = "pill" + (live ? " live" : ""); };

    function pairTokenFromHash() {
      const m = /^#pair=([A-Za-z0-9_-]+)(?:&|$)/.exec(location.hash || "");
      return m ? m[1] : null;
    }

    async function renderPair(token) {
      setStatus("pairing", false);
      const res = await fetch("/approve/pair-info", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const info = await res.json();
      if (!res.ok) {
        app.innerHTML = "";
        const card = document.createElement("div");
        card.className = "card";
        card.innerHTML = "<div class='summary'>Pairing link unavailable</div><div class='muted'></div>";
        card.querySelector(".muted").textContent = info.error || "Link expired. Run hush approvals pair --phone again.";
        app.appendChild(card);
        return;
      }
      app.innerHTML = "";
      const card = document.createElement("div");
      card.className = "card";
      card.innerHTML =
        "<div class='summary'>Pair this device with Face ID / Fingerprint / Touch ID</div>" +
        "<div class='muted'>Approvals for <strong id='rpLabel'></strong> will be signed by this device's hardware passkey. Secret values are never sent here.</div>" +
        "<input id='devName' type='text' maxlength='40' placeholder='Device name (e.g. My iPhone)' />" +
        "<button id='pairBtn' class='primary'>Pair with Biometrics</button>" +
        "<div id='pairErr' class='err'></div>";
      card.querySelector("#rpLabel").textContent = info.rpId;
      app.appendChild(card);
      const nameInput = document.getElementById("devName");
      nameInput.value = info.defaultName || "";
      document.getElementById("pairBtn").onclick = async () => {
        const btn = document.getElementById("pairBtn");
        const errEl = document.getElementById("pairErr");
        errEl.textContent = "";
        btn.disabled = true;
        try {
          if (!navigator.credentials || !window.PublicKeyCredential) {
            throw new Error("WebAuthn is not available here. Make sure you opened this page over HTTPS (or localhost).");
          }
          const cred = await navigator.credentials.create({
            publicKey: {
              rp: { id: info.rpId, name: info.rpName || "hush" },
              user: { id: b64uToBytes(info.userId), name: nameInput.value.trim() || "hush-approver", displayName: nameInput.value.trim() || "hush approver" },
              challenge: b64uToBytes(info.challenge),
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
              authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
              timeout: 120000,
              attestation: "none",
            },
          });
          const reg = await fetch("/approve/register", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              token,
              name: nameInput.value.trim(),
              clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
              attestationObject: bytesToB64u(cred.response.attestationObject),
            }),
          });
          const out = await reg.json();
          if (!reg.ok) throw new Error(out.error || "registration failed");
          saveCred(out);
          history.replaceState(null, "", "/approve");
          startDashboard(out);
        } catch (e) {
          errEl.textContent = e && e.message ? e.message : String(e);
          btn.disabled = false;
        }
      };
    }

    function renderPending(cred) {
      app.innerHTML = "";
      if (!pending.size) {
        const card = document.createElement("div");
        card.className = "card";
        card.innerHTML = "<div class='summary'>Ready for approvals</div><div class='muted'></div>";
        card.querySelector(".muted").textContent = "Paired as " + cred.deviceName + ". Keep this page open or add it to your Home Screen; requests will appear here immediately.";
        app.appendChild(card);
        return;
      }
      for (const req of pending.values()) {
        const card = document.createElement("div");
        card.className = "card";
        const codeEl = document.createElement("div");
        codeEl.className = "code";
        codeEl.textContent = req.code;
        const sumEl = document.createElement("div");
        sumEl.className = "summary";
        sumEl.textContent = req.summary;
        const detEl = document.createElement("div");
        detEl.className = "detail";
        detEl.textContent = (req.detail || []).join("\\n") || "(no extra detail)";
        const row = document.createElement("div");
        row.className = "row";
        const errEl = document.createElement("div");
        errEl.className = "err";

        const act = async (decision, btn) => {
          errEl.textContent = "";
          row.querySelectorAll("button").forEach((b) => (b.disabled = true));
          try {
            let payload = { id: req.id, decision, credentialId: cred.credentialId };
            if (decision !== "deny") {
              const challenge = req.challenges[decision];
              const assertion = await navigator.credentials.get({
                publicKey: {
                  challenge: b64uToBytes(challenge),
                  rpId: location.hostname,
                  allowCredentials: [{ type: "public-key", id: b64uToBytes(cred.credentialId) }],
                  userVerification: "required",
                  timeout: Math.max(5000, req.expires - Date.now()),
                },
              });
              payload.clientDataJSON = bytesToB64u(assertion.response.clientDataJSON);
              payload.authenticatorData = bytesToB64u(assertion.response.authenticatorData);
              payload.signature = bytesToB64u(assertion.response.signature);
            }
            const r = await fetch("/approve/respond", {
              method: "POST",
              headers: { "content-type": "application/json", "authorization": "Bearer " + cred.deviceToken },
              body: JSON.stringify(payload),
            });
            const out = await r.json();
            if (!r.ok) throw new Error(out.error || "failed");
            pending.delete(req.id);
            renderPending(cred);
          } catch (e) {
            errEl.textContent = e && e.message ? e.message : String(e);
            row.querySelectorAll("button").forEach((b) => (b.disabled = false));
          }
        };

        const bOnce = document.createElement("button");
        bOnce.className = "primary";
        bOnce.textContent = "Approve Once";
        bOnce.onclick = () => act("once", bOnce);
        row.appendChild(bOnce);

        if (req.challenges && req.challenges.session) {
          const bSess = document.createElement("button");
          bSess.className = "secondary";
          const mins = Math.max(1, Math.round((req.ttlSeconds || 60) / 60));
          bSess.textContent = "Allow " + mins + "m";
          bSess.onclick = () => act("session", bSess);
          row.appendChild(bSess);
        }

        const bDeny = document.createElement("button");
        bDeny.className = "danger";
        bDeny.textContent = "Deny";
        bDeny.onclick = () => act("deny", bDeny);
        row.appendChild(bDeny);

        card.append(codeEl, sumEl, detEl, row, errEl);
        app.appendChild(card);
      }
    }

    async function startDashboard(cred) {
      renderPending(cred);
      while (true) {
        try {
          setStatus("connecting…", false);
          const res = await fetch("/approve/events", { headers: { authorization: "Bearer " + cred.deviceToken } });
          if (res.status === 401) {
            localStorage.removeItem(STORE_KEY);
            setStatus("unpaired", false);
            app.innerHTML = "<div class='card'><div class='summary'>Device unpaired</div><div class='muted'>Run <code>hush approvals pair --phone</code> on your machine to pair again.</div></div>";
            return;
          }
          if (!res.ok || !res.body) throw new Error("stream error " + res.status);
          setStatus("connected · " + cred.deviceName, true);
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = "";
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf("\\n\\n")) >= 0) {
              const block = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              let ev = "message", data = "";
              for (const line of block.split("\\n")) {
                if (line.startsWith("event:")) ev = line.slice(6).trim();
                else if (line.startsWith("data:")) data += line.slice(5).trim();
              }
              if (!data) continue;
              const parsed = JSON.parse(data);
              if (ev === "approval") { pending.set(parsed.id, parsed); renderPending(cred); }
              else if (ev === "resolved") { pending.delete(parsed.id); renderPending(cred); }
            }
          }
        } catch {
          setStatus("reconnecting…", false);
          await new Promise((r) => setTimeout(r, 2000));
        }
      }
    }

    const pairToken = pairTokenFromHash();
    if (pairToken) renderPair(pairToken);
    else {
      const cred = loadCred();
      if (cred && cred.deviceToken && cred.credentialId) startDashboard(cred);
      else {
        setStatus("not paired", false);
        app.innerHTML = "<div class='card'><div class='summary'>Not paired yet</div><div class='muted'>Run <code>hush approvals pair --phone</code> on your computer and scan the QR code with this device.</div></div>";
      }
    }
  </script>
</body>
</html>`;
}
