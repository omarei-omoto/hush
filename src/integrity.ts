/**
 * What this machine has seen of each vault, and what it refuses to be surprised by.
 *
 * Two jobs, one store (`~/.hush/seen/`):
 *
 * **Rollback detection.** The vault file is authenticated against tampering —
 * every value carries a GCM tag — but authentication says nothing about
 * *freshness*. A member who is revoked keeps their old checkout, in which they
 * are still a recipient and the values are the same ones that are still live.
 * Force-push that file back and they are in again. So a high-water mark of the
 * data-key generation is kept per vault, and going backwards is shouted about.
 *
 * **Pinning (V-1).** Nothing in a vault file says who chose its data key.
 * Anyone who can get a change to `vault.json` merged — without being a member —
 * can mint a new key, wrap it to every member's public key (they are in the
 * file) and to themselves, and seal values they chose. Every member's hush used
 * to open that without a word: planted values were injected, and the next
 * secret anyone added was sealed to a key the attacker holds. So each machine
 * pins, per vault:
 *
 *   - the recipients it has accepted, by fingerprint (names are free text);
 *   - a commitment to the data key behind each generation it has seen;
 *   - which vault lives at which path.
 *
 * A new recipient this machine did not add, a different key for a generation
 * already seen, or a different vault where a known one was, is refused until a
 * person runs `hush team accept`. A member being *removed* is accepted quietly —
 * it only takes access away — and a rotation by someone else is accepted and
 * said once. What pinning cannot tell apart is a teammate's `hush rotate` from a
 * non-member re-keying the vault *without* adding themselves; they learn nothing
 * new that way, but a planted value could still steer a real key somewhere. The
 * signed vault header (hush/v3) closes that.
 *
 * Trust on first use: the first time a machine sees a vault, it is pinned as it
 * stands. Same idea as an SSH host key — it cannot vouch for the first look, but
 * it makes every later substitution loud.
 */
import { mkdirSync, readFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";
import { homedir } from "node:os";
import { dekCommit, isSignedScheme, SCHEME_V4 } from "./crypto.ts";
import { safeText, withoutControls, writeFileAtomic, type Vault, type TrustView } from "./vault.ts";
import { verifyHeader, setKeyCommit } from "./header.ts";

/**
 * Resolved per call, not at import. A module-level constant captures HUSH_HOME
 * before a caller (or a test) can set it — the same trap that made the biometry
 * platform check untestable.
 */
const seenDir = (): string => join(process.env.HUSH_HOME || join(homedir(), ".hush"), "seen");

interface PinnedRecipient {
  name: string;
  pk: string;
  /**
   * The role this machine saw when it accepted the member. Read only by the
   * first signature on a vault pinned before it was signed: the vault's own
   * claim about a role is the signer's to edit, this record is not.
   */
  admin?: boolean;
}

interface Seen {
  vaultId: string;
  /** High-water mark: the newest data-key generation ever seen. */
  generation: number;
  /** High-water marks per restricted set key (for scoped/CI revocations). */
  setGenerations?: Record<string, number>;
  /** Member names at the high-water mark, for "who reappeared" in a rollback. */
  members: string[];
  at: string;
  /** Accepted recipients, by fingerprint. Absent in marks written before pinning. */
  recipients?: Record<string, PinnedRecipient>;
  /** Generation → commitment to the data key seen behind it. */
  commits?: Record<string, string>;
  /** The last generation a "rotated by someone else" notice was shown for. */
  noticed?: number;
  /** hush/v3: the admins this machine trusts to sign, by fingerprint → signing key. */
  admins?: Record<string, string>;
  /** This vault has been seen signed; an unsigned copy of it is a downgrade. */
  signed?: boolean;
  /** Highest signed scheme version seen (3 for hush/v3, 4 for hush/v4); prevents v4 -> v3 downgrade. */
  schemeVersion?: number;
}

const seenPath = (vaultId: string): string => {
  // Plain hush ids (`vlt_<hex>`) keep their direct filename; any id carrying
  // `.` or `:` gets a short hash suffix so two distinct ids can never collapse
  // onto the same file.
  if (/^[A-Za-z0-9_-]+$/.test(vaultId)) return join(seenDir(), `${vaultId}.json`);
  const safe = vaultId.replace(/[^A-Za-z0-9_-]/g, "_");
  const disambig = createHash("sha256").update(vaultId).digest("hex").slice(0, 12);
  return join(seenDir(), `${safe}_${disambig}.json`);
};

const pathsFile = (): string => join(seenDir(), "paths.json");

function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch {
    return null;
  }
}

/** Atomic random temp file + fsync + rename, so a crash or symlink never corrupts pins. */
function writeJson(path: string, value: unknown): void {
  mkdirSync(seenDir(), { recursive: true, mode: 0o700 });
  writeFileAtomic(path, JSON.stringify(value, null, 2) + "\n", 0o600);
}

function readSeen(vaultId: string): Seen | null {
  const s = readJson<Seen>(seenPath(vaultId));
  return s && typeof s === "object" && typeof s.generation === "number" && s.vaultId === vaultId ? s : null;
}

/**
 * Merged, never replaced: the rollback mark and the pins share a file, and a
 * writer that knew about only one of them used to erase the other.
 */
function writeSeen(vaultId: string, patch: Partial<Seen>): void {
  try {
    const current = readSeen(vaultId);
    writeJson(seenPath(vaultId), { ...(current ?? {}), ...patch, vaultId, at: new Date().toISOString() });
  } catch {
    /* a mark is advisory for rollback; pinning re-checks on every open */
  }
}

/** Real paths, not spellings: /var and /private/var are the same file on macOS. */
function realOf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

function readPaths(): Record<string, string> {
  const p = readJson<Record<string, string>>(pathsFile());
  return p && typeof p === "object" ? p : {};
}

function bindPath(path: string, vaultId: string): void {
  const paths = readPaths();
  const key = realOf(path);
  if (paths[key] === vaultId) return;
  paths[key] = vaultId;
  try {
    writeJson(pathsFile(), paths);
  } catch {
    /* unwritable home: the id and roster pins still hold */
  }
}

// ----------------------------------------------------------------- rollback

export interface RollbackWarning {
  vaultId: string;
  seenGeneration: number;
  nowGeneration: number;
  /** Members present now who were gone the last time we looked. */
  reappeared: string[];
}

/**
 * Compare against the high-water mark and advance it.
 *
 * The mark only ever moves forward: observing a rolled-back vault must not
 * quietly accept the lower number, or the warning would fire once and never
 * again.
 */
function setGenerationsOf(vault: Vault): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [env, k] of Object.entries(vault.data.setKeys ?? {})) out[env] = k.generation;
  return out;
}

function findSetRollback(seen: Seen, setKeys: Record<string, { generation: number }> | undefined): { set: string; seen: number; now: number } | null {
  if (!seen.setGenerations || !setKeys) return null;
  for (const [env, k] of Object.entries(setKeys)) {
    const prev = Object.hasOwn(seen.setGenerations, env) ? seen.setGenerations[env] : undefined;
    if (prev !== undefined && k.generation < prev) return { set: env, seen: prev, now: k.generation };
  }
  return null;
}

export function checkAndRecord(vault: Vault): RollbackWarning | null {
  const vaultId = vault.data.id;
  const generation = vault.data.dek.generation;
  const setGens = setGenerationsOf(vault);
  const members = vault.members().map((m) => m.name).sort();
  const seen = readSeen(vaultId);

  if (!seen) {
    // Trust on first use. The roster and the key are pinned on the first
    // decryption, where the data key is in hand to commit to.
    writeSeen(vaultId, { generation, ...(Object.keys(setGens).length ? { setGenerations: setGens } : {}), members });
    return null;
  }

  if (generation < seen.generation) {
    return {
      vaultId,
      seenGeneration: seen.generation,
      nowGeneration: generation,
      reappeared: members.filter((m) => !seen.members.includes(m)),
    };
  }
  const setRb = findSetRollback(seen, vault.data.setKeys);
  if (setRb) {
    return {
      vaultId,
      seenGeneration: setRb.seen,
      nowGeneration: setRb.now,
      reappeared: members.filter((m) => !seen.members.includes(m)),
    };
  }

  // Once a vault is pinned, the mark moves only after a decryption has checked
  // the vault (recordTrusted). Advancing it here, on a bare open, let a forged
  // vault claiming generation 999999 poison the mark before anything looked at
  // whether it was genuine — every real vault afterwards read as rolled back.
  if (seen.commits) return null;

  const sameMembers = members.length === seen.members.length && members.every((m, i) => m === seen.members[i]);
  if (generation > seen.generation || !sameMembers) {
    writeSeen(vaultId, { generation, ...(Object.keys(setGens).length ? { setGenerations: setGens } : {}), members });
  }
  return null;
}

/** Read-only check, for `hush verify` and for callers that must not advance the mark. */
export function inspect(vault: Vault): RollbackWarning | null {
  const seen = readSeen(vault.data.id);
  if (!seen) return null;
  const generation = vault.data.dek.generation;
  if (generation < seen.generation) {
    return {
      vaultId: vault.data.id,
      seenGeneration: seen.generation,
      nowGeneration: generation,
      reappeared: vault.members().map((m) => m.name).filter((m) => !seen.members.includes(m)),
    };
  }
  const setRb = findSetRollback(seen, vault.data.setKeys);
  if (setRb) {
    return {
      vaultId: vault.data.id,
      seenGeneration: setRb.seen,
      nowGeneration: setRb.now,
      reappeared: vault.members().map((m) => m.name).filter((m) => !seen.members.includes(m)),
    };
  }
  return null;
}

/** Deliberately accept the current state — for a real restore from backup. */
export function acceptCurrent(vault: Vault): void {
  // The high-water mark is *set*, not merged upward: accepting a restore means
  // accepting its lower generation as the newest this machine has seen.
  const setGens = setGenerationsOf(vault);
  writeSeen(vault.data.id, {
    generation: vault.data.dek.generation,
    setGenerations: setGens,
    members: vault.members().map((m) => m.name).sort(),
  });
}

export function describeRollback(w: RollbackWarning): string[] {
  const lines = [
    `This vault has gone BACKWARDS: key generation ${w.nowGeneration}, but ${w.seenGeneration} was seen before.`,
    "",
    "A revoked member's old copy would restore their access to every secret in it.",
  ];
  if (w.reappeared.length) {
    lines.push(`Members present again who were gone: ${w.reappeared.join(", ")}`);
  }
  lines.push(
    "",
    "If someone force-pushed the vault, treat every secret in it as compromised.",
    "If you restored a backup on purpose:  hush verify --accept",
  );
  return lines;
}

// ------------------------------------------------------------------ pinning

export interface AddedMember {
  fingerprint: string;
  name: string;
  pk: string;
}

/** Everything about a vault that differs from what this machine has accepted. */
export interface Pending {
  vaultId: string;
  path: string;
  generation: number;
  commit: string;
  /** The key this is about: absent for the vault key, the set's name for a set's own key. */
  set?: string;
  /** A different vault now sits where this one was. */
  replaced?: { was: string };
  /** The data key behind a generation already seen is not the one seen then. */
  keyChanged?: { generation: number };
  /** Recipients present now that this machine never accepted. */
  added: AddedMember[];
  /** Recipients accepted before and gone now. Never a problem on its own. */
  removed: string[];
  /** The generation moved on since the last look, for a notice rather than a refusal. */
  rotated: boolean;
  /** Nothing pinned for this vault yet: this is the first look. */
  firstUse: boolean;
  /** hush/v3: signed by an admin this machine already trusts — its changes are accepted. */
  signedBy?: { fingerprint: string; name: string };
  /** hush/v3: the header's signature does not hold. */
  unsigned?: { why: string };
  /** hush/v3: signed, but by an admin this machine has never seen. */
  unknownSigner?: { fingerprint: string; name: string; spk: string };
  /** hush/v3: the key unwrapped is not the one the signed header commits to. */
  commitMismatch?: boolean;
  /** This vault was signed when this machine last saw it, and is not now. */
  downgraded?: boolean;
  /** The vault key or a restricted set key went backwards to an older generation. */
  rolledBack?: { seen: number; now: number; set?: string };
  /** A pinned recipient's public key changed under the same fingerprint. */
  pkChanged?: { fingerprint: string; name: string }[];
  /** On an unsigned vault, a key wrap exists for no listed authorized member. */
  unlistedWraps?: string[];
}

export const hasProblems = (p: Pending): boolean =>
  Boolean(
    p.replaced || p.keyChanged || p.unsigned || p.unknownSigner || p.commitMismatch || p.downgraded ||
      p.rolledBack || p.pkChanged?.length || p.unlistedWraps?.length ||
      (p.added.length && !p.signedBy),
  );

/**
 * Raised instead of decrypting anything from a vault that changed in a way no
 * person on this machine has accepted.
 *
 * Its own class rather than a ValidationError: nothing about the caller's
 * input is wrong, and the UI and the MCP server both need to tell this apart
 * from an ordinary failure so they can say what to do about it.
 */
export class TrustError extends Error {
  readonly trust = true;
  readonly pending: Pending;
  constructor(pending: Pending) {
    super(describeTrustProblems(pending).join("\n"));
    this.name = "TrustError";
    this.pending = pending;
  }
}

export const isTrustError = (e: unknown): e is TrustError =>
  e instanceof TrustError || (e as { trust?: boolean })?.trust === true;

/** Where the commitment for the key in a view is pinned. */
const commitSlot = (view: TrustView): string => (view.set ? `set:${view.set}:${view.generation}` : String(view.generation));

const commitOf = (view: TrustView): string =>
  view.set ? setKeyCommit(view.dek, view.vaultId, view.set, view.generation) : dekCommit(view.dek, view.vaultId, view.generation);

/** Is this signer one this machine trusts to change who can read the vault? */
function trustedSigner(seen: Seen | null, fp: string, spk: string | undefined): boolean {
  if (seen?.admins) return Boolean(spk) && Object.hasOwn(seen.admins, fp) && seen.admins[fp] === spk;
  // Pinned before the vault was signed (v2): the first signature is trusted
  // only from someone this machine accepted *as an admin* — the upgrade
  // itself. Any accepted member used to count, so a plain member could sign a
  // header adding someone and every machine took it with a notice instead of
  // asking. A pin from before roles were recorded proves nothing either way,
  // so that signature goes to `hush team accept` once.
  if (seen?.recipients) return Object.hasOwn(seen.recipients, fp) && seen.recipients[fp].admin === true;
  return true; // first look: trust on first use
}

/** What differs, without recording anything. Needs the data key to commit to. */
export function pendingChanges(view: TrustView): Pending {
  const seen = readSeen(view.vaultId);
  const commit = commitOf(view);
  const bound = readPaths()[realOf(view.path)];

  const pending: Pending = {
    vaultId: view.vaultId,
    path: view.path,
    generation: view.generation,
    commit,
    ...(view.set ? { set: view.set } : {}),
    added: [],
    removed: [],
    rotated: false,
    firstUse: !seen?.recipients && !seen?.commits,
  };

  if (bound && bound !== view.vaultId) pending.replaced = { was: bound };

  const pinnedCommit = seen?.commits?.[commitSlot(view)];
  if (pinnedCommit && pinnedCommit !== commit) pending.keyChanged = { generation: view.generation };

  // Rollback detection is enforced here (not only as a CLI stderr warning) so
  // replaying a genuine older signed vault can never resurrect revoked admins,
  // undo scoped/CI revocations, or seal new secrets under a revoked key.
  if (seen) {
    if (!view.set && view.generation < seen.generation) {
      pending.rolledBack = { seen: seen.generation, now: view.generation };
    } else if (view.data.dek.generation < seen.generation) {
      pending.rolledBack = { seen: seen.generation, now: view.data.dek.generation };
    } else {
      const setRb = findSetRollback(seen, view.data.setKeys);
      if (setRb) pending.rolledBack = setRb;
    }
  }

  if (seen?.recipients) {
    const pkChanged: { fingerprint: string; name: string }[] = [];
    for (const [fp, r] of Object.entries(view.recipients)) {
      if (!Object.hasOwn(seen.recipients, fp)) {
        pending.added.push({ fingerprint: fp, name: r.name, pk: r.pk });
      } else if (seen.recipients[fp].pk !== r.pk) {
        pkChanged.push({ fingerprint: fp, name: r.name });
      }
    }
    if (pkChanged.length) pending.pkChanged = pkChanged;
    for (const [fp, r] of Object.entries(seen.recipients)) {
      if (!Object.hasOwn(view.recipients, fp)) pending.removed.push(r.name);
    }
  }

  // On unsigned vaults, catch hidden key wraps with no authorized member behind them.
  if (!isSignedScheme(view.data.scheme)) {
    const badWraps: string[] = [];
    for (const fp of Object.keys(view.data.dek.wraps)) {
      const r = Object.hasOwn(view.data.recipients, fp) ? view.data.recipients[fp] : undefined;
      if (!r || r.sets) badWraps.push(fp);
    }
    for (const [env, k] of Object.entries(view.data.setKeys ?? {})) {
      for (const fp of Object.keys(k.wraps)) {
        const r = Object.hasOwn(view.data.recipients, fp) ? view.data.recipients[fp] : undefined;
        if (!r || (r.sets && !r.sets.includes(env))) badWraps.push(`${env}:${fp}`);
      }
    }
    if (badWraps.length) pending.unlistedWraps = badWraps;
  }

  const nowVersion = view.data.scheme === SCHEME_V4 ? 4 : isSignedScheme(view.data.scheme) ? 3 : 2;
  if (isSignedScheme(view.data.scheme)) {
    if (seen?.schemeVersion && nowVersion < seen.schemeVersion) {
      pending.downgraded = true;
    }
    const check = verifyHeader(view.data);
    if (!check.ok) {
      pending.unsigned = { why: check.why };
    } else {
      const signer = view.data.recipients[check.by];
      const signed = view.set ? view.data.setKeys?.[view.set]?.commit : view.data.dek.commit;
      if (signed !== commit) pending.commitMismatch = true;
      if (trustedSigner(seen, check.by, signer.spk)) {
        pending.signedBy = { fingerprint: check.by, name: signer.name };
      } else {
        pending.unknownSigner = { fingerprint: check.by, name: signer.name, spk: signer.spk ?? "" };
      }
    }
  } else if (seen?.signed) {
    pending.downgraded = true;
  }

  // A newer generation than any whose key was checked here is a rotation (or a
  // removal, which rotates). Said once per generation, not on every command.
  if (!view.set && seen?.commits) {
    const checked = Object.keys(seen.commits).filter((k) => /^\d+$/.test(k)).map(Number);
    const newestChecked = checked.length ? Math.max(...checked) : 0;
    if (view.generation > newestChecked && (seen.noticed ?? 0) < view.generation) pending.rotated = true;
  }
  return pending;
}

/**
 * Pin the vault as it stands. Called on first use, after a check that found
 * nothing to object to, when this machine itself wrote the change, and when a
 * person accepted what `hush team accept` showed them.
 */
export function recordTrusted(view: TrustView, opts: { noticed?: boolean } = {}): void {
  const seen = readSeen(view.vaultId);
  const commits = { ...(seen?.commits ?? {}), [commitSlot(view)]: commitOf(view) };
  const recipients: Record<string, PinnedRecipient> = {};
  for (const [fp, r] of Object.entries(view.recipients)) {
    const full = Object.hasOwn(view.data.recipients, fp) ? view.data.recipients[fp] : undefined;
    const admin = full?.role === "admin" && full.ci !== true && !full.sets;
    recipients[fp] = { name: r.name, pk: r.pk, ...(admin ? { admin: true } : {}) };
  }
  const signed = isSignedScheme(view.data.scheme) && verifyHeader(view.data).ok;
  const schemeVersion = view.data.scheme === SCHEME_V4 ? 4 : signed ? 3 : seen?.schemeVersion;
  const admins: Record<string, string> = {};
  if (signed) {
    for (const [fp, r] of Object.entries(view.data.recipients)) {
      if (r.role === "admin" && r.ci !== true && !r.sets && r.spk) admins[fp] = r.spk;
    }
  }
  // Never let a rolled-back vault overwrite pinned admins, recipients, or set high-water marks.
  const dekGen = view.set ? view.data.dek.generation : view.generation;
  const rolledBackDek = Boolean(seen && dekGen < seen.generation);
  const rolledBackSet = Boolean(seen && findSetRollback(seen, view.data.setKeys));
  const newer = !seen || (!rolledBackDek && !rolledBackSet && dekGen >= seen.generation);
  const setGenerations: Record<string, number> = { ...(seen?.setGenerations ?? {}) };
  for (const [env, k] of Object.entries(view.data.setKeys ?? {})) {
    const prev = Object.hasOwn(setGenerations, env) ? setGenerations[env] : 0;
    if (k.generation > prev) setGenerations[env] = k.generation;
  }
  writeSeen(view.vaultId, {
    recipients: rolledBackDek || rolledBackSet ? (seen?.recipients ?? recipients) : recipients,
    commits,
    ...(Object.keys(setGenerations).length ? { setGenerations } : {}),
    ...(signed && !rolledBackDek && !rolledBackSet ? { admins, signed: true, schemeVersion: Math.max(seen?.schemeVersion ?? 0, schemeVersion ?? 3) } : {}),
    // The rollback mark only moves forward here; `hush verify --accept` is the
    // one deliberate way down.
    generation: seen && !newer ? seen.generation : dekGen,
    members: seen && !newer ? seen.members : Object.values(view.recipients).map((r) => r.name).sort(),
    ...(opts.noticed || !seen ? { noticed: Math.max(seen?.noticed ?? 0, view.set ? 0 : view.generation) } : {}),
  });
  bindPath(view.path, view.vaultId);
}

/**
 * The check every decryption goes through (see Vault.dek). Throws TrustError
 * for anything a person has to accept; otherwise pins what it saw and returns
 * what is worth telling them.
 */
export function verifyTrust(view: TrustView): string[] {
  const pending = pendingChanges(view);
  if (hasProblems(pending)) throw new TrustError(pending);
  const notices: string[] = [];
  const names = (xs: string[]) => xs.map((n) => safeText(n, 64)).join(", ");
  if (pending.signedBy && (pending.added.length || pending.removed.length)) {
    const parts = [
      pending.added.length ? `added ${names(pending.added.map((a) => a.name))}` : "",
      pending.removed.length ? `removed ${names(pending.removed)}` : "",
    ].filter(Boolean);
    notices.push(`${safeText(pending.signedBy.name, 64)} changed who can read this vault: ${parts.join("; ")} (signed)`);
  } else if (pending.rotated) {
    notices.push(
      pending.removed.length
        ? `the vault key was rotated by someone else (removed: ${names(pending.removed)})`
        : "the vault key was rotated by someone else",
    );
  }
  if (pending.firstUse && pending.signedBy) {
    notices.push(
      `first look at this vault from this machine: signed by ${safeText(pending.signedBy.name, 64)} (${pending.signedBy.fingerprint}). ` +
        `Check it is really them: hush team verify ${pending.signedBy.fingerprint}`,
    );
  }
  recordTrusted(view, { noticed: pending.rotated });
  return notices;
}

/**
 * Accept exactly what was shown. If the vault changed again between being
 * shown and being accepted — another pull, another process — nothing is
 * recorded: an acceptance covers the members a person actually looked at.
 */
export function acceptPending(view: TrustView, shown: Pending): void {
  const now = pendingChanges(view);
  const same =
    now.vaultId === shown.vaultId &&
    now.commit === shown.commit &&
    now.generation === shown.generation &&
    now.added.map((a) => `${a.fingerprint}:${a.pk}`).sort().join() === shown.added.map((a) => `${a.fingerprint}:${a.pk}`).sort().join() &&
    (now.replaced?.was ?? "") === (shown.replaced?.was ?? "") &&
    (now.unknownSigner?.fingerprint ?? "") === (shown.unknownSigner?.fingerprint ?? "") &&
    (now.unknownSigner?.spk ?? "") === (shown.unknownSigner?.spk ?? "") &&
    Boolean(now.downgraded) === Boolean(shown.downgraded);
  if (!same) {
    throw new Error("The vault changed again while you were looking at it. Run `hush team accept` again.");
  }
  if (now.unsigned || now.commitMismatch || now.downgraded) {
    throw new Error(
      "This vault's signature does not hold (or was downgraded from signed to unsigned), so it cannot be accepted. Restore it (hush team reject shows how).",
    );
  }
  if (now.rolledBack) {
    throw new Error(
      `This vault went backwards to generation ${now.rolledBack.now} (was ${now.rolledBack.seen}). ` +
        "If you intentionally restored an older backup, run `hush verify --accept` instead.",
    );
  }
  if (now.pkChanged?.length || now.unlistedWraps?.length) {
    throw new Error(
      "This vault contains an altered recipient key or unlisted key wrap, which no hush command produces. Restore the vault (hush team reject shows how).",
    );
  }
  // A different data key behind a generation already seen is the one change no
  // hush command makes, so there is nothing a person could be agreeing to.
  // Accepting it used to overwrite the pinned commitment — the only evidence.
  if (now.keyChanged) {
    throw new Error(
      `The data key behind generation ${now.keyChanged.generation} is not the one this machine saw, which no hush command does. ` +
        "It cannot be accepted. Restore the vault (hush team reject shows how).",
    );
  }
  recordTrusted(view, { noticed: true });
  // An admin nobody here had seen is trusted from now on: that is what was accepted.
  if (now.unknownSigner) {
    const seen = readSeen(view.vaultId);
    writeSeen(view.vaultId, { admins: { ...(seen?.admins ?? {}), [now.unknownSigner.fingerprint]: now.unknownSigner.spk } });
  }
}

/**
 * Fingerprints listed in a vault that this machine has not accepted — without
 * the data key, for `hush team ls`. A v3 vault signed by an admin this machine
 * trusts has none: its signature is the acceptance. Empty on a first look.
 */
export function unacceptedMembers(vault: Vault): string[] {
  const seen = readSeen(vault.data.id);
  if (!seen?.recipients) return [];
  if (isSignedScheme(vault.data.scheme)) {
    const check = verifyHeader(vault.data);
    if (check.ok && trustedSigner(seen, check.by, vault.data.recipients[check.by]?.spk)) return [];
  }
  return Object.keys(vault.data.recipients).filter((fp) => !Object.hasOwn(seen.recipients!, fp));
}

/** Plain sentences a person can act on. Never a value; names go through safeText. */
export function describeTrustProblems(p: Pending): string[] {
  const lines: string[] = [];
  if (p.replaced) {
    lines.push(
      `A different vault is now at ${p.path} (${p.vaultId}, where ${p.replaced.was} was).`,
      "  Someone replaced this project's vault. Nothing will be decrypted or added until you accept it.",
    );
  }
  if (p.downgraded) {
    lines.push(
      "This vault was signed by an admin when this machine last saw it, and it is not signed now.",
      "  Stripping the signature is how a forged vault would get past the check. Treat it as forged.",
    );
  }
  if (p.unsigned) {
    lines.push(
      `This vault's signed header does not hold: ${p.unsigned.why}.`,
      "  Someone changed who can read it without an admin's signature. Treat it as forged.",
    );
  }
  if (p.commitMismatch) {
    lines.push(
      `The key you unwrapped${p.set ? ` for set "${p.set}"` : ""} is not the one the vault's signed header names.`,
      "  Someone swapped a key wrap without an admin's signature. Treat it as forged.",
    );
  }
  if (p.unknownSigner) {
    lines.push(
      `This vault is signed by ${safeText(p.unknownSigner.name, 64) ?? "someone"} (${p.unknownSigner.fingerprint}), an admin this machine has not seen before.`,
      `  Check it is really them before accepting: hush team verify ${p.unknownSigner.fingerprint}`,
    );
  }
  if (p.rolledBack) {
    lines.push(
      `This vault went BACKWARDS${p.rolledBack.set ? ` on set "${safeText(p.rolledBack.set, 64)}"` : ""}: key generation ${p.rolledBack.now}, but ${p.rolledBack.seen} was seen before.`,
      "  Replaying an older vault would restore revoked members' access and could seal new secrets under a revoked key.",
      "  If you intentionally restored a backup:  hush verify --accept",
    );
  }
  if (p.pkChanged?.length) {
    lines.push(
      `A member's public key changed under an existing fingerprint (${p.pkChanged.map((x) => `${safeText(x.name, 64)} (${x.fingerprint})`).join(", ")}).`,
      "  No hush command replaces a key in place. Treat this vault as forged.",
    );
  }
  if (p.unlistedWraps?.length) {
    lines.push(
      `This vault has ${p.unlistedWraps.length} key wrap(s) belonging to no authorized member (${p.unlistedWraps.slice(0, 4).join(", ")}).`,
      "  Someone could decrypt the vault without appearing in hush team ls. Treat it as forged.",
    );
  }
  if (p.keyChanged) {
    lines.push(
      `The data key behind generation ${p.keyChanged.generation} of this vault is not the one this machine saw before.`,
      "  No hush command does that: re-keying always moves to a new generation. Treat this vault as forged.",
    );
  }
  if (p.added.length && !p.signedBy) {
    lines.push("This vault's membership changed, and nobody on this machine accepted it:");
    for (const a of p.added) {
      lines.push(`  new: ${safeText(a.name, 64) ?? "unknown"}  ${a.pk.slice(0, 24)}…  (fingerprint ${a.fingerprint})`);
    }
    lines.push(
      "  A member added by someone who is not a real teammate would read every secret added from now on,",
      "  so hush will not decrypt or add anything here until you have checked with whoever added them.",
    );
  }
  // A signature that does not hold is not something to accept: nobody can
  // vouch for the forged part, whoever you ask. Restoring is the only way out.
  if (p.unsigned || p.commitMismatch || p.downgraded || p.keyChanged || p.rolledBack || p.pkChanged?.length || p.unlistedWraps?.length) {
    lines.push("  This cannot be accepted. Restore the vault from before it changed:  hush team reject   (shows how)");
  } else {
    lines.push("  If you expected this:  hush team accept", "  If you did not:        hush team reject   (how to undo it)");
  }
  // Every line, not just the fields known to come from the file: the next
  // field someone adds to a message should not have to remember.
  return lines.map(withoutControls);
}
