/**
 * Human-in-the-loop approval, and secret entry that bypasses the chat.
 *
 * Two problems this solves:
 *
 *  1. An agent asking for a credential normally means the human pastes it into
 *     the conversation — where it is now in the transcript, the provider's logs,
 *     and anything downstream. Instead the agent asks hush, hush opens a native
 *     secure-input dialog on the human's screen, and the value goes from the
 *     keyboard into the vault without passing through the model at all.
 *
 *  2. A tool call that uses a live credential should be a decision the human
 *     makes, not something that happens silently. Every gated action shows a
 *     dialog naming exactly what will run, with a short code that also appears
 *     in the agent's tool result — so the transcript and the screen can be
 *     checked against each other.
 *
 * macOS, GNOME and KDE desktops get native dialogs (see dialogs.ts for how a
 * backend is picked). A machine with no one at it — over SSH, in a container —
 * sends the request to a paired approver through a relay (relay.ts), which
 * answers with a signature this machine checks. With neither, it is refused
 * rather than handed a file to answer: the answer has to be *something the
 * gated caller cannot supply*, and a file in the project is something an agent
 * with a shell can write.
 */
import { randomInt } from "node:crypto";
import { platform } from "node:os";
import { authenticate, biometryStatus, type BiometryMode, type BiometryResult } from "./biometry.ts";
import { detectBackend, ttlLabel } from "./dialogs.ts";
import { approversFor, pairedApprovers, relayApprove } from "./relay.ts";
import { requestWebAuthnApproval, webAuthnApprovalAvailable, webAuthnHasDedicatedApprover } from "./approvals-web.ts";
import { activeMeshUnlock, hasMeshPeerApprovers, requestMeshPeerApproval } from "./devices.ts";

export type Decision = "once" | "session" | "deny" | "timeout";

export interface ApprovalRequest {
  /** "run" | "add" | "reveal" — matched against policy.requireApproval. */
  action: string;
  /** One line naming exactly what will happen. */
  summary: string;
  /** Extra context lines shown in the dialog. */
  detail?: string[];
  /** Grace-cache key, e.g. "run:fal/acme". */
  scope: string;
  /** How long a "session" approval lasts. */
  ttlSeconds: number;
  timeoutMs?: number;
  /**
   * "required" — only a fingerprint approves; refuse if biometry is unavailable.
   * "preferred" — fingerprint if possible, otherwise the click dialog.
   * "off" — click dialog only.
   */
  biometry?: BiometryMode;
  /**
   * Whether the answer may include "allow for a while" as well as "allow once".
   *
   * Defaults to true, which suits a long-lived process (the MCP server, `hush
   * ui`): the grant lives in that process's memory and covers the next request
   * with the same scope. A one-shot command passes false, because its grant
   * dies with it and offering the longer option would be a promise it cannot
   * keep.
   */
  sessionGrant?: boolean;
  /**
   * The code to show, when it was chosen elsewhere: a request relayed from
   * another machine carries that machine's code, which is the one in the
   * agent's transcript there.
   */
  code?: string;
  /**
   * Answer here or nowhere: set for a request that arrived *through* the relay,
   * so a device that is both an approver and a requester never forwards one on.
   */
  noRelay?: boolean;
  /**
   * Do not read or populate this process's grant cache: used by the relay
   * approver listener so it always prompts the human and returns a real
   * `via: "biometry" | "dialog"` instead of a cached hit that lacks a
   * fresh biometric proof.
   */
  noCache?: boolean;
  /**
   * The tailnet login a broker request came from. When a device is paired
   * for that person, the request goes there, and not to this machine's
   * screen: the person whose agent asked is the one who should answer.
   */
  approverFor?: string;
}

export interface ApprovalResult {
  decision: Decision;
  code: string;
  cached: boolean;
  /** How the human actually approved, for the audit log. */
  via: "biometry" | "dialog" | "cache" | "relay" | "none";
  note?: string;
}

/**
 * Evaluated per call, not at import: the optional seams on `ApprovalDeps` —
 * real callers never pass them — let tests exercise the Linux branches of
 * dialogs.ts's `detectBackend` from any host and resolve a dialog program to a
 * fixture.
 *
 * Note what is *not* here: a way for the environment to choose the dialog
 * program. That is the whole point of dialogs.ts's `systemProgram`.
 */
const currentBackend = (deps: Pick<ApprovalDeps, "platform" | "resolveDialogProgram"> = {}) =>
  detectBackend({
    env: process.env,
    platform: deps.platform ?? platform,
    ...(deps.resolveDialogProgram ? { resolveProgram: deps.resolveDialogProgram } : {}),
  });

/**
 * Whether anything on this machine can put an approval in front of a human: a
 * dialog program or a fingerprint reader. When neither exists every gated
 * action is refused, so a caller about to turn approvals on should say so.
 */
export function approvalPromptAvailable(): boolean {
  return (
    Boolean(currentBackend()) ||
    biometryStatus().available ||
    webAuthnApprovalAvailable() ||
    hasMeshPeerApprovers() ||
    pairedApprovers().length > 0
  );
}

/**
 * scope -> epoch ms when the session approval lapses. Process-lifetime only.
 * Keys include the vault directory: two vaults both using scope "run:default"
 * must not share a grant.
 */
const granted = new Map<string, number>();

const grantKey = (hushDir: string, scope: string): string => `${hushDir}\u0000${scope}`;


/**
 * Nothing here is written to disk, and that is the point.
 *
 * An approval used to be mirrored into `.hush/grants.local.json` so that
 * "Allow 15 min" survived the next `hush` invocation being a new process. That
 * file lives inside the project, which is exactly the directory an agent with
 * a shell can write, so the agent could pre-authorise its own approval — the
 * same defect as the pending-request queue, in a different file. A grant is
 * only worth something if the process reading it is the process the human
 * answered, so that is where it lives now: the map above, gone when the
 * process is.
 *
 * The practical effect: the long-lived surfaces (the MCP server, `hush ui`)
 * still honour "Allow 15 min" for as long as they are running, and a fresh
 * `hush` command asks again. A one-shot command is offered "Allow once" only,
 * because that is all it can honestly promise — see `sessionGrant`.
 */

/**
 * Test seam: forget every cached approval.
 *
 * With a `hushDir`, only that project's grants are cleared. With none, every
 * grant this process has handed out is cleared, which is what every existing
 * caller wants: they run inside a single node:test process and expect a clean
 * slate between tests without knowing which scratch directory a previous test
 * used.
 */
export function clearApprovalCache(hushDir?: string): void {
  if (!hushDir) return void granted.clear();
  const prefix = `${hushDir}\u0000`;
  for (const k of granted.keys()) if (k.startsWith(prefix)) granted.delete(k);
}

const newCode = (): string => String(randomInt(1000, 10000));

// ------------------------------------------------------------------ approval

/**
 * Seam for tests, and only for tests.
 *
 * The biometric outcomes that matter most — a human pressing *cancel*, and a
 * machine with no enrolled finger — cannot be produced on demand from a test.
 * Injecting the prompt is the only way to cover them. Deliberately *not* an
 * environment variable: `HUSH_BIOMETRY_FAKE=ok` would be an ambient switch that
 * makes every fingerprint check succeed, which anything running as you — an
 * agent included — could set. A parameter can only be supplied by a caller
 * inside this process, and no production caller supplies one.
 *
 * `platform` is the same idea applied to dialog-backend selection: real code
 * never sets it (the default is node:os's actual `platform()`), but a test
 * can claim to be "linux" while running on this Mac to exercise the zenity/
 * kdialog branches of dialogs.ts's `detectBackend` — again a parameter rather
 * than an env var, for the same reason.
 */
export interface ApprovalDeps {
  authenticate: (reason: string, timeoutMs: number) => Promise<BiometryResult>;
  platform?: () => string;
  /**
   * Same idea applied to the dialog program: real callers never supply one, so
   * the program is always resolved by dialogs.ts's `systemProgram` (fixed
   * OS-owned paths, root-owned, not group/world-writable). A test supplies a
   * resolver to point at a fixture.
   */
  resolveDialogProgram?: (cmd: "osascript" | "zenity" | "kdialog" | "powershell") => string | null;
}

/**
 * One line of a prompt, exactly as it will be read. Parts of a request come
 * from whoever asked — an agent's arguments, a broker caller's command and
 * folder — and a line break in them could forge lines below the summary
 * ("Sends: (nothing)") or push the real ones out of view; a text-direction
 * override could make "evil.sh" read as something else. So every line is
 * flattened here, where all requests come in: breaks become a visible ⏎,
 * other control and direction characters go, and length is bounded.
 */
export function promptLine(s: string, max = 300): string {
  const flat = String(s)
    .replace(/\r\n|[\r\n\u2028\u2029\u0085]/g, " ⏎ ")
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "")
    .replace(/\t/g, " ");
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** At most this many detail lines; a request is not allowed to bury its own last lines. */
const MAX_DETAIL_LINES = 12;

export async function requestApproval(
  hushDir: string,
  rawReq: ApprovalRequest,
  deps: ApprovalDeps = { authenticate },
): Promise<ApprovalResult> {
  const detail = (rawReq.detail ?? []).map((l) => promptLine(l));
  const req: ApprovalRequest = {
    ...rawReq,
    summary: promptLine(rawReq.summary),
    detail: detail.length > MAX_DETAIL_LINES ? [...detail.slice(0, MAX_DETAIL_LINES - 1), `… and ${detail.length - MAX_DETAIL_LINES + 1} more`] : detail,
  };
  const code = req.code ?? newCode();

  // One place a grant can live: this process's map. Nothing is read from the
  // project, so there is nothing there for an agent to write — see the comment
  // above `granted` for why "run" was not exempted from that.
  // One-shot requests (sessionGrant: false) never consume a cached window.
  const key = grantKey(hushDir, req.scope);
  if (req.sessionGrant !== false && !req.noCache) {
    const until = granted.get(key);
    if (until && until > Date.now()) {
      granted.set(key, until);
      return { decision: "session", code, cached: true, via: "cache" };
    }
  }

  const timeoutMs = req.timeoutMs ?? 120_000;
  const mode: BiometryMode = req.biometry ?? "off";
  // The two switches the environment has, HUSH_NO_DIALOG and HUSH_BIOMETRY=off,
  // may only ever make hush refuse. They used to also *select* the relay: with
  // the local prompt switched off, a request went to whichever approver was
  // paired, so the gated process could set a variable on the hush it spawned
  // and have its request answered somewhere other than this screen. The relay
  // stays the answer for a machine that really has no prompt, not one told to
  // pretend it has none.
  const promptSwitchedOff = process.env.HUSH_NO_DIALOG === "1";
  const biometrySwitchedOff = process.env.HUSH_BIOMETRY === "off";

  // Cross-device biometric unlock: if the user already bio-authed on one of
  // their trusted devices on this LAN/Tailnet within the bounded unlock window,
  // honor that Ed25519-signed grant for routine secret use ("run" / "request").
  // Plaintext reveals ("reveal") and vault mutations ("add") always ask fresh.
  if (
    (req.action === "run" || req.action === "request") &&
    !req.noCache &&
    !req.noRelay &&
    !promptSwitchedOff &&
    !biometrySwitchedOff
  ) {
    const meshUnlock = await activeMeshUnlock();
    if (meshUnlock) {
      if (req.sessionGrant !== false) {
        granted.set(key, Math.min(Date.now() + req.ttlSeconds * 1000, meshUnlock.grant.expiresAt));
      }
      return {
        decision: req.sessionGrant === false ? "once" : "session",
        code,
        cached: true,
        via: "biometry",
        note: `unlocked via ${meshUnlock.deviceName} (biometric mesh)`,
      };
    }
  }

  // A broker request from someone with their own paired phone/Mac passkey or relay device: ask them there.
  if (req.approverFor && !req.noRelay && !biometrySwitchedOff && webAuthnHasDedicatedApprover(req.approverFor)) {
    return viaWebAuthn(hushDir, req, code, timeoutMs);
  }
  if (req.approverFor && !req.noRelay && approversFor(req.approverFor).some((p) => p.for?.includes(req.approverFor!))) {
    return viaRelay(hushDir, req, code, timeoutMs, mode === "required");
  }

  if (mode !== "off") {
    // The reason string is the only thing the system sheet shows, so include
    // key context lines (who asked, what gets sent/injected) rather than only detail[0].
    const important = (req.detail ?? []).filter((l) => /^(From:|To:|Injects:|Sends:|Using sets:)/.test(l));
    const ctx = important.length ? important.slice(0, 3) : (req.detail ?? []).slice(0, 2);
    const reason = promptLine([req.summary, ...ctx].filter(Boolean).join(" — "), 240);
    const bio = await deps.authenticate(reason, Math.min(timeoutMs, 60_000));

    if (bio === "ok") {
      // A one-shot caller (sessionGrant: false) gets exactly this action. The
      // dialog path already withheld "Allow for a while" from it; a touch used
      // to grant the full TTL anyway, so in a long-lived process (the broker)
      // one fingerprint approved every repeat for as long as approvals last.
      if (req.sessionGrant === false) return { decision: "once", code, cached: false, via: "biometry" };
      const expiresAt = Date.now() + req.ttlSeconds * 1000;
      if (!req.noCache) granted.set(key, expiresAt);
      return { decision: "session", code, cached: false, via: "biometry" };
    }
    if (bio === "denied") {
      return { decision: "deny", code, cached: false, via: "biometry" };
    }
    if (!biometrySwitchedOff && webAuthnApprovalAvailable(req.approverFor)) {
      if (!req.noRelay && hasMeshPeerApprovers()) {
        return viaPhoneAndMeshPeer(hushDir, req, code, timeoutMs, true);
      }
      return viaWebAuthn(hushDir, req, code, timeoutMs);
    }
    if (mode === "required") {
      // No fingerprint here; a trusted device on LAN/Tailnet or a paired relay approver will do.
      if (!req.noRelay && !biometrySwitchedOff && hasMeshPeerApprovers()) {
        const peer = await viaMeshPeer(hushDir, req, code, timeoutMs, true);
        if (peer) return peer;
      }
      if (!req.noRelay && !biometrySwitchedOff && approversFor(req.approverFor).length) return viaRelay(hushDir, req, code, timeoutMs, true);
      return {
        decision: "deny",
        code,
        cached: false,
        via: "none",
        note: "policy requires biometry, but it is unavailable on this machine",
      };
    }
    // "preferred" and unavailable: fall through to the click dialog.
  }

  const backend = currentBackend(deps);
  if (!backend && !promptSwitchedOff && webAuthnApprovalAvailable(req.approverFor)) {
    if (!req.noRelay && hasMeshPeerApprovers()) {
      return viaPhoneAndMeshPeer(hushDir, req, code, timeoutMs, false);
    }
    return viaWebAuthn(hushDir, req, code, timeoutMs);
  }
  if (!backend && !req.noRelay && !promptSwitchedOff && hasMeshPeerApprovers()) {
    const peer = await viaMeshPeer(hushDir, req, code, timeoutMs, false);
    if (peer) return peer;
  }
  if (!backend && !req.noRelay && !promptSwitchedOff && approversFor(req.approverFor).length) {
    return viaRelay(hushDir, req, code, timeoutMs, false);
  }
  if (!backend) {
    // Nothing can put this request in front of a human: no dialog program, and
    // no fingerprint helper was available a moment ago. The old fallback wrote
    // the request to a file and accepted a matching answer file, which is not
    // an approval — an agent with a shell writes that file itself, and the
    // whole gate becomes a formality. Refusing is the honest answer, and the
    // note says which of the two things would make it work.
    return {
      decision: "deny",
      code,
      cached: false,
      via: "none",
      note: "no prompt is available on this machine (no dialog program and no fingerprint helper)",
    };
  }

  // A one-shot caller passes sessionGrant: false. Offering "Allow 15 min" from
  // a process that exits with the command would be a promise it cannot keep,
  // now that a grant is not written anywhere it could survive the process.
  const sessionGrant = req.sessionGrant !== false;
  const decision = await backend.approve(
    {
      summary: req.summary,
      detail: req.detail ?? [],
      code,
      ttlLabel: sessionGrant ? ttlLabel(req.ttlSeconds) : null,
    },
    timeoutMs,
  );

  if (decision === "session" && !req.noCache) {
    const expiresAt = Date.now() + req.ttlSeconds * 1000;
    granted.set(key, expiresAt);
  }
  return { decision, code, cached: false, via: "dialog" };
}

/**
 * The approval, answered on a paired phone or other Mac via WebAuthn passkey
 * (Face ID / Android Fingerprint / Touch ID, with UV=1 cryptographically checked).
 */
async function viaWebAuthn(
  hushDir: string,
  req: ApprovalRequest,
  code: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<ApprovalResult> {
  const sessionGrant = req.sessionGrant !== false;
  const outcome = await requestWebAuthnApproval(
    {
      action: req.action,
      summary: req.summary,
      detail: req.detail ?? [],
      code,
      ttlSeconds: sessionGrant ? req.ttlSeconds : null,
      ...(req.approverFor ? { approverFor: req.approverFor } : {}),
    },
    timeoutMs,
    signal,
  );
  if (!outcome) return { decision: "deny", code, cached: false, via: "none", note: "no paired phone/WebAuthn approver" };
  if (outcome.decision === "session" && !req.noCache) {
    granted.set(grantKey(hushDir, req.scope), Date.now() + req.ttlSeconds * 1000);
  }
  return {
    decision: outcome.decision,
    code,
    cached: false,
    via: outcome.via,
    ...(outcome.note ? { note: outcome.note } : {}),
  };
}

/**
 * The approval, answered directly over LAN/Tailnet by a trusted computer
 * (e.g. Touch ID on your Mac when approving a command on your Linux/Windows PC).
 */
async function viaMeshPeer(
  hushDir: string,
  req: ApprovalRequest,
  code: string,
  timeoutMs: number,
  biometry: boolean,
  signal?: AbortSignal,
): Promise<ApprovalResult | null> {
  const sessionGrant = req.sessionGrant !== false;
  const outcome = await requestMeshPeerApproval(
    {
      action: req.action,
      summary: req.summary,
      detail: req.detail ?? [],
      code,
      ttlSeconds: sessionGrant ? req.ttlSeconds : null,
      biometry,
    },
    timeoutMs,
    signal,
  );
  if (!outcome) return null;
  if (outcome.decision === "session" && !req.noCache) {
    granted.set(grantKey(hushDir, req.scope), Date.now() + req.ttlSeconds * 1000);
  }
  return {
    decision: outcome.decision,
    code,
    cached: false,
    via: outcome.via === "biometry" ? "biometry" : outcome.via === "dialog" ? "dialog" : "none",
    ...(outcome.note ? { note: outcome.note } : {}),
  };
}

/**
 * Race a paired phone/passkey AND any reachable trusted computer simultaneously:
 * whichever human touches Fingerprint or Touch ID first wins immediately, and
 * the other device's pending prompt is cleanly cancelled.
 */
async function viaPhoneAndMeshPeer(
  hushDir: string,
  req: ApprovalRequest,
  code: string,
  timeoutMs: number,
  biometry: boolean,
): Promise<ApprovalResult> {
  const ac = new AbortController();
  const isDecisive = (r: ApprovalResult | null): boolean =>
    Boolean(r && (r.decision === "once" || r.decision === "session" || (r.decision === "deny" && r.via !== "none")));

  return new Promise<ApprovalResult>((resolve) => {
    let finished = false;
    let remaining = 2;
    let fallback: ApprovalResult | null = null;

    const settle = (res: ApprovalResult) => {
      if (finished) return;
      finished = true;
      ac.abort();
      resolve(res);
    };

    const onOne = (res: ApprovalResult | null) => {
      if (finished) return;
      if (res && isDecisive(res)) {
        settle(res);
        return;
      }
      if (res && (!fallback || (fallback.decision !== "timeout" && res.decision === "timeout"))) {
        fallback = res;
      }
      remaining--;
      if (remaining === 0) {
        settle(fallback ?? { decision: "deny", code, cached: false, via: "none", note: "no paired approver answered" });
      }
    };

    void viaWebAuthn(hushDir, req, code, timeoutMs, ac.signal).then(onOne, () => onOne(null));
    void viaMeshPeer(hushDir, req, code, timeoutMs, biometry, ac.signal).then(onOne, () => onOne(null));
  });
}

/**
 * The approval, answered on a paired device through the relay. A "session"
 * answer is cached here exactly as a local one would be: the grant lives in
 * this process, which is the one the person answered.
 */
async function viaRelay(
  hushDir: string,
  req: ApprovalRequest,
  code: string,
  timeoutMs: number,
  biometry: boolean,
): Promise<ApprovalResult> {
  const sessionGrant = req.sessionGrant !== false;
  const outcome = await relayApprove(
    {
      action: req.action,
      summary: req.summary,
      detail: req.detail ?? [],
      code,
      ttlSeconds: sessionGrant ? req.ttlSeconds : null,
      biometry,
    },
    timeoutMs,
    req.approverFor,
  );
  if (!outcome) return { decision: "deny", code, cached: false, via: "none", note: "no paired approver" };
  if (outcome.decision === "session") granted.set(grantKey(hushDir, req.scope), Date.now() + req.ttlSeconds * 1000);
  return {
    decision: outcome.decision,
    code,
    cached: false,
    via: "relay",
    ...(outcome.note ? { note: outcome.note } : outcome.approver ? { note: `answered on ${outcome.approver} (${outcome.via})` } : {}),
  };
}

// ------------------------------------------------------------- secret entry

export interface SecretEntryResult {
  value: string | null;
  cancelled: boolean;
}

/**
 * Ask the human for a secret value on their own screen.
 * The value is returned to the caller in-process and never rendered anywhere
 * the model can see it.
 */
export async function promptForSecretNatively(
  label: string,
  context: string[],
  timeoutMs = 180_000,
  deps: Pick<ApprovalDeps, "platform" | "resolveDialogProgram"> = {},
): Promise<SecretEntryResult> {
  const backend = currentBackend(deps);
  if (!backend) return { value: null, cancelled: false };
  const clean = context.map((l) => promptLine(l));
  const lines = clean.length > MAX_DETAIL_LINES ? [...clean.slice(0, MAX_DETAIL_LINES - 1), `… and ${clean.length - MAX_DETAIL_LINES + 1} more`] : clean;
  return backend.enterSecret({ title: "hush — add a secret", lines, label: promptLine(label, 120) }, timeoutMs);
}

export const nativeDialogsAvailable = (): boolean => currentBackend() !== null;
