/**
 * Leases: the values of some sets, handed by a tailnet broker to one enrolled
 * machine, for one command (docs/TAILNET.md, step 3).
 *
 * This is the one broker path where a real value leaves the broker, so it is
 * fenced on every side:
 *
 * - It is sealed to the requesting machine's hush key: a fresh data key
 *   wrapped for that key (the vault's own X25519 wrap), and the payload sealed
 *   under it with the lease id bound in. An agent that calls the endpoint
 *   itself gets ciphertext.
 * - That key must be enrolled first, by a person, and is tied to the tailnet
 *   user and device that enrolled it. A key made up on the spot is refused.
 * - The broker asks before every lease, showing the exact command.
 * - The payload names the command, its arguments and an expiry a minute
 *   out. The client refuses one that does not match what it asked for.
 *
 * What it cannot do is take a value back. Once the child process has it, it
 * has it — a lease of a long-lived key is "given once, logged". Real expiry
 * needs keys minted per use (a later step).
 */
import { randomBytes } from "node:crypto";
import {
  canonicalJson, decodeSpk, newDek, openValue, sealValue, unwrapDek, unwrapDekPq, verifySignature,
  wrapDek, wrapDekPq, XWING_PUB_BYTES, type Identity, type Opener, type PqWrap, type Signer, type Wrap,
} from "./crypto.ts";
import { parseJson } from "./json.ts";

export const LEASE_VERSION = 1;
/** How long a sealed lease may sit unopened. */
export const LEASE_TTL_MS = 60_000;

export interface LeasePayload {
  v: typeof LEASE_VERSION;
  id: string;
  command: string;
  args: string[];
  sets: string[];
  secrets: Record<string, string>;
  /** ms since the epoch after which the client refuses it. */
  exp: number;
}

export interface SealedLease {
  id: string;
  wrap: Wrap | PqWrap;
  sealed: ReturnType<typeof sealValue>;
  /** Optional Ed25519 signature by the broker's pinned signing key. */
  sig?: string;
}

/** The AAD context: a lease's ciphertext is only ever a lease with this id. */
const CONTEXT = "hush-lease";
const LEASE_SIG_DOMAIN = Buffer.from("hush/lease/v1\n");

function leaseSigInput(lease: Pick<SealedLease, "id" | "wrap" | "sealed">): Buffer {
  return Buffer.concat([LEASE_SIG_DOMAIN, Buffer.from(canonicalJson({ id: lease.id, wrap: lease.wrap, sealed: lease.sealed }))]);
}

export function sealLease(
  fields: Omit<LeasePayload, "v" | "id" | "exp">,
  recipientPub: Buffer,
  now = Date.now(),
  signer?: Signer,
): SealedLease {
  const id = randomBytes(16).toString("hex");
  const payload: LeasePayload = { v: LEASE_VERSION, id, exp: now + LEASE_TTL_MS, ...fields };
  const dek = newDek();
  try {
    const wrap: Wrap | PqWrap =
      recipientPub.length === XWING_PUB_BYTES ? wrapDekPq(dek, recipientPub) : wrapDek(dek, recipientPub);
    const base: SealedLease = {
      id,
      wrap,
      sealed: sealValue(dek, CONTEXT, id, JSON.stringify(payload), LEASE_VERSION),
    };
    if (signer) {
      base.sig = signer.sign(leaseSigInput(base)).toString("base64url");
    }
    return base;
  } finally {
    dek.fill(0);
  }
}

/**
 * Open a lease on the machine it was sealed for (X25519 or post-quantum X-Wing),
 * and check it is the one that was asked for: same command, same arguments, not
 * expired, and signed by the pinned broker key when one is provided. Throws otherwise.
 */
export function openLease(
  lease: SealedLease,
  id: Identity | Opener,
  expect: { command: string; args: string[] },
  now = Date.now(),
  brokerSpk?: string,
): LeasePayload {
  if (!lease || typeof lease.id !== "string" || !/^[0-9a-f]{32}$/.test(lease.id)) throw new Error("the broker's answer is not a lease");
  if (brokerSpk) {
    if (typeof lease.sig !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(lease.sig)) {
      throw new Error("the lease is missing the broker's signature");
    }
    const ok = verifySignature(decodeSpk(brokerSpk), leaseSigInput(lease), Buffer.from(lease.sig, "base64url"));
    if (!ok) throw new Error("the lease's broker signature does not verify");
  }
  const dek = "pq" in lease.wrap && lease.wrap.pq === "xwing"
    ? (() => {
        const pq = "pq" in id ? id.pq : undefined;
        if (!pq) throw new Error("this lease requires a post-quantum X-Wing identity");
        return unwrapDekPq(lease.wrap, pq);
      })()
    : unwrapDek(lease.wrap as Wrap, { pub: id.pub!, priv: id.priv! });
  let payload: LeasePayload;
  try {
    payload = parseJson(openValue(dek, CONTEXT, lease.id, lease.sealed, LEASE_VERSION)) as LeasePayload;
  } finally {
    dek.fill(0);
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error("the lease payload is malformed");
  if (payload.v !== LEASE_VERSION || payload.id !== lease.id) throw new Error("the lease does not match its own id");
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) throw new Error("the lease carries no valid expiry");
  if (payload.exp < now) throw new Error("the lease expired before it was used");
  if (payload.command !== expect.command || !Array.isArray(payload.args) || !payload.args.every((a) => typeof a === "string") || JSON.stringify(payload.args) !== JSON.stringify(expect.args)) {
    throw new Error("the lease is for a different command than the one asked for");
  }
  if (!Array.isArray(payload.sets) || !payload.sets.every((s) => typeof s === "string")) {
    throw new Error("the lease carries malformed sets");
  }
  if (!payload.secrets || typeof payload.secrets !== "object" || Array.isArray(payload.secrets)) {
    throw new Error("the lease carries no values");
  }
  for (const [k, v] of Object.entries(payload.secrets)) {
    if (typeof k !== "string" || typeof v !== "string") throw new Error("the lease carries a non-string secret");
  }
  return payload;
}
