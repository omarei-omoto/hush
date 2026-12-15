/**
 * What the app's page is told: the folder, its sets and keys (masked), the team, the
 * agent, the ladder. `/api/state` returns this, and so does every write.
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { type CrawlStatus, crawlOnce, crawlRoots, crawlStatus, isProjectRoot, isSetAside, listHidden, listProjects, projectGroups } from "./projects.ts";
import { join, basename, parse as parsePath } from "node:path";
import { homedir } from "node:os";
import { scanTree, looksLikeSecret } from "./scan.ts";
import { setupState } from "./setup.ts";
import { loadPolicy, DEFAULT_POLICY } from "./mcp.ts";
import { approvalPromptAvailable } from "./approval.ts";
import { readPolicyFile } from "./policy.ts";
import { assess } from "./posture.ts";
import { biometryStatus } from "./biometry.ts";
import { AGENTS, mcpRegistrations } from "./agents.ts";
import { Vault, ValidationError } from "./vault.ts";
import { librarySets, openGlobal, usedSets, globalVaultName, globalVaultExists, namedVaults, ensureProjectVault, suggestSets, LIBRARY_DEFAULT, linkNameFor, placeOf, allowedAt, parseKeyLink, parseGroupLink, libraryGroups, setsInGroup, sameFolder } from "./library.ts";
import { requireIdentity, publicKeyOf, hushHome, type ResolvedIdentity } from "./identity.ts";
import { isStale, pushesFor } from "./push.ts";
import { loadTrustedDevices } from "./devices.ts";
import { hostById } from "./hosts.ts";
import { CATALOG, suggestedHostsForSet } from "./services.ts";
import { preview } from "./redact.ts";
import { isTrustError } from "./integrity.ts";

export interface UiCtx {
  /**
   * The project's own vault file. May not exist on disk yet — a links-only or
   * brand-new folder has none until something writes into it — so every use
   * of this must check existsSync() first rather than assume Vault.open() is
   * safe to call.
   */
  vaultPath: string;
  hushDir: string;
  /** The folder hush is serving: where a scan for env-var usage looks, and the name a first project vault takes. */
  root: string;
  defaultEnv: string;
}

/**
 * Which of the three states this folder is in, checked fresh from disk each
 * time rather than cached on ctx: a request can create the vault mid-flight
 * (see projectVault()), and the state() call at the end of that same request
 * has to see the result.
 */
function folderState(ctx: UiCtx): "unset" | "links-only" | "vault" {
  if (existsSync(ctx.vaultPath)) return "vault";
  // Any marker findHushDir() itself accepts means the folder was set up, even
  // before it earns a vault of its own.
  if (existsSync(join(ctx.hushDir, "envs.json")) || existsSync(join(ctx.hushDir, "link.json"))) return "links-only";
  return "unset";
}

/** The project's vault, only if this folder already has one — never Vault.open() on a path that may not exist. */
export function openProjectVault(ctx: UiCtx): Vault | null {
  return existsSync(ctx.vaultPath) ? Vault.open(ctx.vaultPath) : null;
}

/**
 * The project's vault, required. Used by every endpoint that operates on an
 * existing project secret and has no business creating one on the caller's
 * behalf (reveal, move, tag, renaming a set) — the 400 names the state rather
 * than crashing on Vault.open(missing file).
 */
export function requireProjectVault(ctx: UiCtx): Vault {
  const v = openProjectVault(ctx);
  if (v) return v;
  throw new ValidationError(
    folderState(ctx) === "unset"
      ? "This folder isn't set up for hush yet — use the panel on the page to pick sets for it first."
      : "This folder has no vault of its own yet — add a project secret or a teammate to make one.",
  );
}

/** The founding-member shape Vault.create()/ensureProjectVault() want, built the same way `hush init` builds it. */
function memberOf(id: ResolvedIdentity): Parameters<typeof Vault.create>[2] {
  const name = process.env.USER || process.env.USERNAME || "me";
  return id.pub
    ? { name, pub: id.pub, priv: id.priv }
    : id.se
      ? { name, sePub: id.se.pub }
      : { name, ageRecipient: id.age!.recipients[0] };
}

/**
 * Open this project's vault, making one the moment something actually needs
 * to write into it — a links-only folder has no business carrying key
 * material before that. Every write path allowed to create the vault funnels
 * through here, so "made on first write, toast once" is one behavior rather
 * than four near-duplicates that could drift apart.
 */
export function projectVault(ctx: UiCtx, id: ResolvedIdentity): { vault: Vault; created: boolean } {
  return ensureProjectVault(ctx.hushDir, memberOf(id), basename(ctx.root));
}

/**
 * What an agent's presence looks like on disk — the same four facts `hush
 * doctor` checks (cli.ts), read the same way, so the page and the CLI never
 * disagree about whether an agent is wired up here.
 */
function agentStatus(ctx: UiCtx): {
  mcpRegistered: boolean;
  skillInstalled: boolean;
  policyFilePresent: boolean;
  policyFloorPresent: boolean;
} {
  // Every agent hush knows, not only Claude Code's files — as `hush doctor` does.
  const read = (p: string): string | null => {
    try {
      return readFileSync(p, "utf8");
    } catch {
      return null;
    }
  };
  const skills = AGENTS.flatMap((g) => [g.skill.project(ctx.root), g.skill.global?.(process.env)]);
  return {
    mcpRegistered: mcpRegistrations(ctx.root, process.env, read).length > 0,
    skillInstalled: skills.some((p) => !!p && existsSync(p)),
    policyFilePresent: existsSync(join(ctx.hushDir, "policy.json")),
    policyFloorPresent: existsSync(join(hushHome(), "policy.json")),
  };
}

interface ResolutionLine {
  /**
   * Index into `used` — the entry this line belongs to, so up/down and "stop
   * using" act on the right one even when "default" prints two lines (see
   * below: it is two floors, not one).
   */
  usedIndex: number;
  /** Only the first line for a usedIndex carries the reorder/remove controls. */
  first: boolean;
  name: string;
  label: string;
  note: string;
  removable: boolean;
}

/**
 * What a run actually gets, without decrypting anything — the same branching
 * composeSets() (library.ts) uses to build the real layers, reading only set
 * metadata (Vault#sets/#hasSet) rather than Vault#materialize(). /api/state
 * has to stay value-blind, and composeSets() is not: it decrypts every layer
 * to build the run's environment, which would make rendering this list alone
 * enough to prompt a hardware key.
 */
function resolutionLines(vault: Vault | null, libraryVault: Vault | null, used: string[]): ResolutionLine[] {
  const lines: ResolutionLine[] = [];
  used.forEach((name, usedIndex) => {
    let first = true;
    const push = (label: string, note: string, removable: boolean) => {
      lines.push({ usedIndex, first, name, label, note, removable });
      first = false;
    };
    if (name === "default") {
      push("default", vault?.hasSet("default") ? "(this folder)" : "(this folder, once you add one)", false);
      return;
    }
    if (name === LIBRARY_DEFAULT) {
      push("default", libraryVault?.hasSet("default") ? "(library)" : "(not found)", true);
      return;
    }
    const projSet = vault?.sets().find((s) => s.name === name);
    if (projSet) { push(projSet.label, "(this folder)", true); return; }
    const group = parseGroupLink(name);
    if (group !== null) {
      const g = libraryGroups(libraryVault).find((x) => x.slug === group);
      push(g ? g.label : group, g ? "(global group)" : "(not found)", true);
      return;
    }
    const pick = parseKeyLink(name);
    if (pick) { push(pick.key, "(global key)", true); return; }
    const libSet = libraryVault?.sets().find((s) => s.name === name);
    if (libSet) { push(libSet.label, libSet.project ? "(only this project)" : "(library)", true); return; }
    push(name, "(not found)", true);
  });
  return lines;
}

/**
 * What this folder's code reads from the environment, for the page's "your
 * code needs" panel. Names and file paths only — scanning never looks at a
 * value. Cached briefly because state() runs after every click and a large
 * repo is not worth walking that often; a few seconds stale is invisible.
 */
/**
 * The setup checklist (src/setup.ts) for the "Finish setting up" card. It
 * reads a few dozen small files (agents' configs, the policy), so it is kept
 * for a few seconds like the code scan, and dropped when a step is skipped.
 */
const ONBOARDING_TTL_MS = 10_000;
let onboardingCache: { root: string; at: number; value: ReturnType<typeof onboardingView> } | null = null;
function onboardingView(root: string) {
  const st = setupState(root);
  return {
    done: st.done,
    total: st.total,
    next: st.next?.id ?? null,
    steps: st.steps.map((s) => ({ id: s.id, title: s.title, kind: s.kind, status: s.status, detail: s.detail, command: s.command ?? null })),
  };
}
function onboarding(root: string) {
  if (onboardingCache && onboardingCache.root === root && Date.now() - onboardingCache.at < ONBOARDING_TTL_MS) return onboardingCache.value;
  onboardingCache = { root, at: Date.now(), value: onboardingView(root) };
  return onboardingCache.value;
}
export function forgetOnboarding(): void {
  onboardingCache = null;
}

const SCAN_TTL_MS = 10_000;
/**
 * The page waits on this, so it gets a much smaller budget than `hush scan`.
 * A project's code fits easily; a folder that does not fit is not a project
 * anyway, and a partial answer is kept for minutes, not seconds — walking the
 * same oversized tree again on every click is what made the page feel stuck.
 */
const UI_SCAN_LIMITS = { maxEntries: 30_000, deadlineMs: 1_500 };
const PARTIAL_SCAN_TTL_MS = 5 * 60_000;
type Need = { name: string; sites: string[]; declared: boolean };
let scanCache: { root: string; at: number; needs: Need[]; partial: boolean; ttl: number } | null = null;
function codeNeeds(root: string): { needs: Need[]; partial: boolean } {
  if (scanCache && scanCache.root === root && Date.now() - scanCache.at < scanCache.ttl) return scanCache;
  // The home folder and a drive's root are where `hush ui` lands when it is
  // opened from a fresh terminal. Neither is a codebase, and walking one is
  // minutes of reading other people's files to fill a panel nobody asked for.
  if (root === homedir() || root === parsePath(root).root) {
    scanCache = { root, at: Date.now(), needs: [], partial: false, ttl: Number.POSITIVE_INFINITY };
    return scanCache;
  }
  let needs: Need[] = [];
  let partial = false;
  try {
    const r = scanTree(root, UI_SCAN_LIMITS);
    partial = r.truncated;
    needs = r.usages.slice(0, 300).map((u) => ({ name: u.name, sites: u.sites.slice(0, 3), declared: u.declared }));
  } catch {
    /* an unreadable tree is not a reason for the page to fail */
  }
  scanCache = { root, at: Date.now(), needs, partial, ttl: partial ? PARTIAL_SCAN_TTL_MS : SCAN_TTL_MS };
  return scanCache;
}

export function state(ctx: UiCtx) {
  const id = requireIdentity();
  const fState = folderState(ctx);
  // Never Vault.open() a project vault that does not exist yet — that is
  // exactly the crash a links-only or brand-new folder used to hit.
  const vault = fState === "vault" ? Vault.open(ctx.vaultPath) : null;

  // "default" is the floor, then linked sets in the order they were added —
  // this is the one order the whole page agrees on: which sets a run actually
  // gets, and in what precedence. A card's position in it is what "used ·
  // 2nd" means; a set not in the list at all gets no position.
  const used = usedSets(ctx.hushDir);
  const positionOf = (name: string): number | null => {
    const i = used.indexOf(name);
    return i === -1 ? null : i;
  };

  // A vault whose membership or key changed without anyone here accepting it
  // is not decrypted — not even for a masked preview (V-1). The page still
  // loads, with the previews blank and the reason at the top, because the
  // answer is a terminal command a person runs, not a button an agent that
  // can see this page's URL could press.
  let trust: string[] | null = null;
  const describe = (v: Vault, scope: string) => {
    try {
      return v.list(scope).map((i) => ({
        key: i.key,
        preview: preview(v.get(id, scope, i.key)),
        updatedBy: i.updatedBy,
        updatedAt: i.updatedAt,
        note: i.note ?? "",
      }));
    } catch (e) {
      if (!isTrustError(e)) throw e;
      trust ??= e.message.split("\n").map((l) => l.trim()).filter(Boolean);
      return [];
    }
  };

  // A set may be kept for some folders only ("only in"): the page shows the
  // rule, and does not offer the set where it would be refused.
  const place = placeOf(ctx.hushDir);
  const usableHere = (onlyIn?: string[]) => !onlyIn || allowedAt(onlyIn, place);
  const projectSets = vault
    ? vault.sets().map((s) => ({
        where: "project" as const,
        name: s.name,
        label: s.label,
        description: s.description ?? "",
        whenToUse: s.whenToUse ?? "",
        source: s.source ?? "",
        onlyIn: s.onlyIn ?? [],
        onlyHosts: s.onlyHosts ?? [],
        suggestedHosts: suggestedHostsForSet(s.name, s.keys),
        usableHere: usableHere(s.onlyIn),
        keys: s.keys,
        secrets: describe(vault, s.name),
        used: used.includes(s.name),
        position: positionOf(s.name),
      }))
    : [];

  // The library is a second vault, and it may not exist yet or may not be
  // readable by this identity. Neither is a reason for the whole page to fail,
  // so it degrades to an empty list with a note rather than a 500.
  let library: ReturnType<typeof librarySets> = [];
  let libraryError = "";
  let libraryVault: Vault | null = null;
  try {
    // Another project's own sets are its business: not offered, not shown, not previewed here.
    library = librarySets().filter((s) => !s.project || sameFolder(s.project, place));
    libraryVault = openGlobal();
  } catch (e) {
    libraryError = (e as Error).message.split("\n")[0];
  }

  const librarySetsOut = library.map((s) => ({
    where: "library" as const,
    name: s.name,
    label: s.label,
    description: s.description ?? "",
    whenToUse: s.whenToUse ?? "",
    source: s.source ?? "",
    onlyIn: s.onlyIn ?? [],
    onlyHosts: s.onlyHosts ?? [],
    suggestedHosts: suggestedHostsForSet(s.name, s.keys),
    usableHere: usableHere(s.onlyIn),
    keys: s.keys,
    group: s.group ?? "",
    // Kept for this project only: listed with its own keys, not among your global ones.
    own: Boolean(s.project),
    secrets: libraryVault ? describe(libraryVault, s.name) : [],
    // What the page sends to /api/link: the library's default is recorded as
    // library:default, because a plain "default" means this folder's own.
    link: linkNameFor("library", s.name),
    used: used.includes(linkNameFor("library", s.name)),
    position: positionOf(linkNameFor("library", s.name)),
  }));

  // A folder with no marker at all gets offered a one-click setup: what its
  // code references, and which library sets already cover that. Only worth
  // computing once there is no project yet — a linked or vaulted project has
  // already made this choice.
  const { needs: allNeeds, partial: needsPartial } = codeNeeds(ctx.root);
  // Only what is worth a warning: a variable that looks like a credential, or
  // one hush already holds somewhere. NODE_ENV, PORT and the like are read by
  // every program and kept in no secrets manager, and listing them as
  // "missing" buried the few that mattered.
  const held = new Set<string>([...projectSets.flatMap((s) => s.keys), ...library.flatMap((s) => s.keys)]);
  const needs = allNeeds.filter((n) => held.has(n.name) || looksLikeSecret(n.name));
  const needsOrdinary = allNeeds.length - needs.length;
  const suggestion = fState === "unset" ? (() => {
    const needed = needs.map((u) => u.name);
    const files = new Set<string>();
    for (const u of needs) for (const site of u.sites) files.add(site);
    return {
      needed,
      files: files.size,
      ...suggestSets(needed, library.filter((s) => usableHere(s.onlyIn)).map((s) => ({ name: s.name, keys: s.keys }))),
    };
  })() : undefined;

  // No project vault to name you in: fall back to the library's membership,
  // then to what a first vault would call you, rather than crashing on
  // vault.memberName() with no vault to ask.
  const meName = vault ? vault.memberName(id) : libraryVault ? libraryVault.memberName(id) : (process.env.USER || process.env.USERNAME || "me");

  // The repo's own file, read raw: its requireApproval is what this project
  // adds on top of this machine's choice, and its TTL is the project's own.
  const repoPolicy = readPolicyFile(join(ctx.hushDir, "policy.json"));
  const effectivePolicy = loadPolicy(ctx.hushDir);
  const posture = assess(vault, ctx.hushDir, ctx.root);

  return {
    vault: vault ? vault.data.name : null,
    // hush/v3: only an admin can change who can read it, and every member checks.
    signed: vault ? vault.signed : null,
    trust,
    me: { name: meName, pk: publicKeyOf(id) },
    defaultEnv: ctx.defaultEnv,
    folder: { root: ctx.root, state: fState, hushDir: ctx.hushDir },
    // Derived for one release: this used to be the only signal for "no
    // project to show"; folder.state is now the real source of truth and the
    // page reads that instead. Kept in case anything else still reads it.
    standalone: fState === "unset",
    ...(suggestion ? { suggestion } : {}),
    global: {
      name: globalVaultName(),
      exists: globalVaultExists(),
      others: namedVaults().filter((v) => v !== globalVaultName()),
      error: libraryError,
    },
    // Every named set in your library, and whether this project uses it. The
    // masked previews come too: without them you could see a library set but
    // not work on the keys inside it, and the state everyone starts in is one
    // big unnamed pile that needs carving up.
    library: librarySetsOut,
    // Where this project's keys were sent from this machine (push.ts), and
    // which of them have a newer value here than there.
    pushes: pushesFor(place).map((r) => ({
      key: r.key,
      host: r.host,
      label: hostById(r.host)?.label ?? r.host,
      ...(r.name ? { name: r.name } : {}),
      ...(r.target ? { target: r.target } : {}),
      ...(r.env ? { env: r.env } : {}),
      at: r.at,
      ...(r.source ? { where: r.source.where, set: r.source.set } : {}),
      stale: isStale(r, vault, libraryVault) === true,
    })),
    // Folders of global sets: a project can use one whole ("group:<slug>").
    groups: libraryGroups(libraryVault).map((g) => ({
      name: g.slug,
      label: g.label,
      link: g.link,
      sets: g.sets,
      used: used.includes(g.link),
      position: positionOf(g.link),
    })),
    // Fed to the "for a service…" hint on the new-set form, so naming a set
    // for a known service (e.g. twilio) can prefill its variable names.
    catalog: Object.entries(CATALOG).map(([id2, d]) => ({ id: id2, label: d.label, vars: d.vars })),
    project: projectSets,
    used,
    // What a run actually gets, in precedence order — the numbered list on
    // the "This folder" section. Value-blind: see resolutionLines().
    resolution: resolutionLines(vault, libraryVault, used),
    policy: {
      // What applies here: this machine's choice (or the defaults), plus what
      // the repository adds — which the page shows and cannot switch off.
      requireApproval: effectivePolicy.requireApproval,
      repoRequires: Array.isArray(repoPolicy.requireApproval) ? repoPolicy.requireApproval.filter((x) => typeof x === "string") : [],
      // The repo's own value when it has one, so the page shows the number the
      // dialog's button is actually built from.
      approvalTtlSeconds: repoPolicy.approvalTtlSeconds ?? DEFAULT_POLICY.approvalTtlSeconds,
      biometry: effectivePolicy.biometry,
      // So the page does not offer "preferred" fingerprint approval on a
      // machine that has no fingerprint reader to prefer.
      biometryAvailable: biometryStatus().available,
      // Whether anything here can put an approval in front of a person. When
      // nothing can, every gated action is refused, and the page says so.
      promptAvailable: approvalPromptAvailable(),
    },
    // Names only: which variables this folder's code reads, and where.
    needs,
    needsPartial,
    needsOrdinary,
    onboarding: onboarding(ctx.root),
    agent: agentStatus(ctx),
    posture: {
      rung: posture.rung,
      name: posture.name,
      next: posture.next ? { label: posture.next.label, command: posture.next.command ?? "", why: posture.next.why ?? "" } : null,
    },
    members: vault
      ? vault.members().map((m) => ({
          name: m.name,
          role: m.role,
          pk: m.pk,
          fingerprint: m.fingerprint,
          kind: m.kind === "age" || m.kind === "se" ? "hardware" : "key",
          canDecrypt: m.canDecrypt,
          // hush/v3: a scoped member reads only these; a CI identity is a machine.
          sets: m.sets ?? null,
          ci: m.ci === true,
        }))
      : [],
    missingDevices: loadTrustedDevices()
      .filter((d) => !vault || !Object.values(vault.data.recipients).some((r) => r.pk === d.pk))
      .map((d) => ({ id: d.id, name: d.name, scope: d.scope })),
  };
}

// ------------------------------------------------------------------- hub

export interface HubProject {
  root: string;
  name: string;
  /** "vault": its own encrypted vault; "links-only": only your global keys; "codebase": found, not set up for hush yet. */
  state: "vault" | "links-only" | "codebase";
  /** Distinct key names a run here gets: its own vault's, plus every global key it uses. */
  keys: number;
  /** Of those, how many come from your global keys. */
  fromGlobal: number;
  /** The folder this app was started in. */
  started: boolean;
  /** What the crawl found (codebase.ts): stack, branch, last activity, the credentials its code reads. */
  stack: string[];
  branch?: string;
  active?: string;
  credentials: string[];
  /** Credentials its code reads that a run here does not get. */
  lacking: string[];
  /** Of those, the ones your global keys have — a drag away. */
  inGlobal: string[];
  plaintextEnv: boolean;
  /** Its project group in the app, if any. */
  group?: string;
  /** Who its git remote belongs to ("github.com/omoto"). */
  owner?: string;
}

/**
 * Every project and codebase hush knows, for the sidebar and Home. Names and
 * counts only: nothing is decrypted, and a project's vault is opened just far
 * enough to list its key names. The first call starts the background crawl.
 */
export function hubState(startedRoot: string): {
  projects: HubProject[];
  hidden: { root: string; name: string }[];
  /** Project groups, with how many projects each holds. */
  groups: { label: string; count: number }[];
  crawl: CrawlStatus;
  roots: string[];
  rootsChosen: boolean;
  platform: string;
} {
  crawlOnce();
  const library = librarySets();
  let libraryVault: Vault | null = null;
  try {
    libraryVault = openGlobal();
  } catch {
    // An unreadable library still leaves a list of projects to show.
  }
  // A set kept for one project is that project's, not one of your global keys.
  const globalKeys = new Set(library.filter((s) => !s.project).flatMap((s) => s.keys));
  const librarySet = (name: string) => library.find((s) => s.name === name);
  const listed = listProjects();
  const realStart = (() => {
    try {
      return realpathSync(startedRoot);
    } catch {
      return startedRoot;
    }
  })();
  // The folder the app started in is listed even if hush has not remembered it
  // yet — unless the person hid or removed it.
  if (isProjectRoot(realStart) && !listed.some((p) => p.root === realStart) && !isSetAside(realStart)) {
    listed.unshift({ root: realStart, seen: new Date().toISOString(), hush: true });
  }
  const projects = listed.map((p): HubProject => {
    const root = p.root;
    const hushDir = join(root, ".hush");
    const vaultPath = join(hushDir, "vault.json");
    const own = new Set<string>();
    const projectSets = new Set<string>();
    let state: HubProject["state"] = p.hush ? "links-only" : "codebase";
    if (existsSync(vaultPath)) {
      state = "vault";
      try {
        for (const s of Vault.open(vaultPath).sets()) {
          projectSets.add(s.name);
          for (const k of s.keys) own.add(k);
        }
      } catch {
        // A vault this machine cannot open still belongs on the list.
      }
    }
    const global = new Set<string>();
    if (p.hush) {
      for (const link of usedSets(hushDir)) {
        if (link === "default" || projectSets.has(link)) continue;
        const group = parseGroupLink(link);
        const pick = parseKeyLink(link);
        if (group !== null) {
          for (const set of setsInGroup(libraryVault, group)) for (const k of librarySet(set)?.keys ?? []) global.add(k);
        } else if (pick) global.add(pick.key);
        else {
          const s = librarySet(link === LIBRARY_DEFAULT ? "default" : link);
          // Its own keys, kept in your library only for it, count as its own.
          for (const k of s?.keys ?? []) (s?.project && sameFolder(s.project, root) ? own : global).add(k);
        }
      }
    }
    const all = new Set([...own, ...global]);
    const d = p.details;
    // What counts: names that look like credentials, and any name you already
    // keep (in this project or as a global key), the same rule as the project page.
    const credentials = (d?.reads ?? d?.credentials ?? []).filter((n) => looksLikeSecret(n) || globalKeys.has(n) || all.has(n));
    const lacking = credentials.filter((c) => !all.has(c));
    return {
      root,
      name: basename(root),
      state,
      keys: all.size,
      fromGlobal: global.size,
      started: root === realStart,
      stack: d?.stack ?? [],
      ...(d?.branch ? { branch: d.branch } : {}),
      ...(d?.active ? { active: d.active } : {}),
      credentials,
      lacking,
      inGlobal: lacking.filter((c) => globalKeys.has(c)),
      plaintextEnv: d?.plaintextEnv ?? false,
      ...(p.group ? { group: p.group } : {}),
      ...(d?.owner ? { owner: d.owner } : {}),
    };
  });
  const { roots, chosen } = crawlRoots();
  const hidden = listHidden().map((p) => ({ root: p.root, name: basename(p.root) }));
  return { projects, hidden, groups: projectGroups(), crawl: crawlStatus(), roots, rootsChosen: chosen, platform: process.platform };
}

export { looksLikeSecret } from "./scan.ts";
