/**
 * The global library, and what a project takes from it.
 *
 * Two levels, because people keep secrets at two levels:
 *
 *   - **Global.** Your own named env sets — "Acme Production", "Personal /
 *     fal" — in one vault under ~/.hush. They live in exactly one place, so
 *     rotating a key is one edit rather than one edit per project.
 *   - **Project.** The repo's own vault, committed and shared with the team,
 *     plus a list naming which global sets this project uses.
 *
 * A project *links* a global set rather than copying it. The keys never enter
 * the repo, so a teammate who clones it does not get them — which is the point:
 * the repo says "this project needs a set called acme-production" and each
 * person supplies their own. Copying would also mean two copies that drift, and
 * a rotation that silently only half-applied.
 *
 * A library set can instead belong to one project (EnvMeta.project): kept
 * "only in this project", it is not one of your global keys, and hush refuses
 * it anywhere else. placement.ts moves sets and keys between the two, and
 * files global sets into groups.
 *
 * Resolution order is least specific first: global links, then the project's
 * own environment, then any service accounts chosen for the run. The project
 * wins over the library, and an explicit `--with` wins over both.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { homedir } from "node:os";
import { Vault, namedVaultPath, ValidationError, loadUse, assertProjectHushDir, onlyInAllows, assertScopeName, assertKeyName, slugifyEnv, writeFileAtomic, writeRepoFile, type EnvMeta } from "./vault.ts";
import { hushHome } from "./identity.ts";
import type { Opener } from "./crypto.ts";
import { setNameFor } from "./services.ts";
import { parseJson } from "./json.ts";

// ------------------------------------------------------------------- config

interface Config {
  /** Which named vault under ~/.hush/vaults is the global library. */
  globalVault?: string;
}

const configPath = (): string => join(hushHome(), "config.json");

export function loadConfig(): Config {
  try {
    return JSON.parse(readFileSync(configPath(), "utf8")) as Config;
  } catch {
    return {};
  }
}

export function saveConfig(patch: Config): void {
  mkdirSync(hushHome(), { recursive: true, mode: 0o700 });
  writeFileSync(configPath(), JSON.stringify({ ...loadConfig(), ...patch }, null, 2) + "\n");
}

/**
 * The library's vault name. HUSH_GLOBAL_VAULT wins, then the config file, then
 * "global" — so someone who already keeps everything in a vault called
 * "personal" can adopt it rather than start again.
 */
export const globalVaultName = (): string =>
  process.env.HUSH_GLOBAL_VAULT || loadConfig().globalVault || "global";

export const globalVaultPath = (): string => namedVaultPath(globalVaultName());

export const globalVaultExists = (): boolean => existsSync(globalVaultPath());

/** Named vaults that already exist, so a first run can offer them. */
export function namedVaults(): string[] {
  const dir = join(hushHome(), "vaults");
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && existsSync(join(dir, e.name, "vault.json")))
      .map((e) => e.name)
      .sort();
  } catch {
    return [];
  }
}

export function openGlobal(): Vault | null {
  return globalVaultExists() ? Vault.open(globalVaultPath()) : null;
}

// ------------------------------------------------------------- project links

/**
 * `.hush/envs.json` — which global sets this project uses.
 *
 * Kept apart from `use.json` deliberately. That file maps a service to an
 * account and is read as a flat object in half a dozen places; quietly giving
 * it a second shape would have meant an `envs` key showing up as if it were a
 * service named "envs".
 */
export interface LinkedEnvs {
  use: string[];
}

const linksPath = (hushDir: string): string => join(hushDir, "envs.json");

export function loadLinks(hushDir: string): string[] {
  try {
    const raw = parseJson(readFileSync(linksPath(hushDir), "utf8")) as LinkedEnvs;
    return Array.isArray(raw?.use) ? raw.use.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/**
 * Dedupe keeping each name's *last* position. Sets are layered later-wins,
 * so when a name is listed twice the later mention is the one that counts —
 * "`--use a`" on a set the project already uses means "and let a win now".
 */
function lastMentionWins(names: string[]): string[] {
  return [...new Set([...names].reverse())].reverse();
}

/**
 * How a project names the library's own `default` set in envs.json. The
 * project has a `default` of its own, so the plain name would mean that one.
 *
 * The library is a catalog, not a floor: nothing in it reaches a folder until
 * that folder asks for it. Its default set used to sit under every run in
 * every folder, which made every key you ever saved "just to have it" part of
 * every project on the machine.
 */
export const LIBRARY_DEFAULT = "library:default";

/**
 * One key of a library set, rather than the whole set: "openai#OPENAI_API_KEY".
 * What dragging a single global key onto a project records. A set name cannot
 * contain "#" (assertScopeName), so a key link can never be read as a set.
 */
export function parseKeyLink(link: string): { set: string; key: string } | null {
  const at = link.indexOf("#");
  if (at <= 0 || at === link.length - 1) return null;
  return { set: link.slice(0, at), key: link.slice(at + 1) };
}

/** The library set a link points at: "library:default" is the library's own default. */
const librarySetOf = (link: string): string => (link === LIBRARY_DEFAULT ? "default" : link);

export const keyLinkName = (set: string, key: string): string => `${set === "default" ? LIBRARY_DEFAULT : set}#${key}`;

// ------------------------------------------------------------------ groups

/**
 * A group of library sets — "AI stack", holding fal, OpenAI and Anthropic —
 * is a folder for your global keys (EnvMeta.group), and a project can use one
 * whole: "group:<slug>" in its list. Every set filed under the group reaches
 * it, including one filed there later. A set name cannot contain ":"
 * (assertScopeName), so a group link can never be read as a set.
 */
export const GROUP_PREFIX = "group:";

export const groupSlug = (label: string): string => slugifyEnv(label);

export const groupLinkName = (label: string): string => GROUP_PREFIX + groupSlug(label);

/** The group a link names, by its slug, or null for any other link. */
export function parseGroupLink(link: string): string | null {
  return link.startsWith(GROUP_PREFIX) && link.length > GROUP_PREFIX.length ? link.slice(GROUP_PREFIX.length) : null;
}

/** The project a library set is kept for (EnvMeta.project), or null for a global one. */
export function ownerOf(vault: Vault | null, name: string): string | null {
  const p = vault?.hasSet(name) ? vault.envMeta(name).project : undefined;
  return typeof p === "string" && p ? p : null;
}

/** Two absolute folders are the same one: separators and a trailing slash aside, and case aside where the file system ignores it. */
export function sameFolder(a: string, b: string, platform: string = process.platform): boolean {
  const tidy = (p: string) => {
    let s = p.replace(/\\/g, "/");
    while (s.length > 1 && s.endsWith("/")) s = s.slice(0, -1);
    return platform === "darwin" || platform === "win32" ? s.toLowerCase() : s;
  };
  return tidy(a) === tidy(b);
}

/**
 * The library sets filed under a group, by exact name, in label order. A set
 * kept for one project is never part of a group, whatever its metadata says.
 */
export function setsInGroup(library: Vault | null, slug: string): string[] {
  if (!library) return [];
  return library
    .envNames()
    .filter((n) => {
      const m = library.envMeta(n);
      return typeof m.group === "string" && !m.project && groupSlug(m.group) === slug;
    })
    .sort((a, b) => library.envLabel(a).localeCompare(library.envLabel(b)));
}

/** Every group in the library: its slug, the label it shows, and its sets. */
export function libraryGroups(library: Vault | null): { slug: string; label: string; link: string; sets: string[] }[] {
  if (!library) return [];
  const bySlug = new Map<string, string>();
  for (const n of library.envNames()) {
    const m = library.envMeta(n);
    if (typeof m.group !== "string" || m.project) continue;
    const label = m.group.trim();
    if (label && !bySlug.has(groupSlug(label))) bySlug.set(groupSlug(label), label);
  }
  return [...bySlug.entries()]
    .map(([slug, label]) => ({ slug, label, link: GROUP_PREFIX + slug, sets: setsInGroup(library, slug) }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** The name to record in envs.json for a set living in `where`. */
export function linkNameFor(where: "library" | "project", name: string): string {
  return where === "library" && name === "default" ? LIBRARY_DEFAULT : name;
}

/**
 * Where a command is running, for a set's "only in" rule: the project's root
 * (the folder holding .hush), or the working directory outside a project. The
 * real path, so a symlink cannot walk a set into a folder it is not allowed in.
 */
export function placeOf(hushDir: string | null): string {
  const p = hushDir ? dirname(resolve(hushDir)) : process.cwd();
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

/** The folders a set is limited to, or null when it may be used anywhere. */
export const onlyInOf = (vault: Vault | null, name: string): string[] | null => {
  const onlyIn = vault?.hasSet(name) ? vault.envMeta(name).onlyIn : undefined;
  return Array.isArray(onlyIn) && onlyIn.length ? onlyIn : null;
};

/**
 * The place is a real path (placeOf), so the fixed part of each pattern — up
 * to its first wildcard — is made real too: "/tmp/x" must match a project at
 * "/private/tmp/x", and a code folder reached through a symlink must still
 * match. The place itself is never un-resolved, so a symlink named like an
 * allowed folder but pointing elsewhere is refused.
 */
function realPattern(pattern: string): string {
  const p = pattern.trim();
  const expanded = p === "~" ? homedir() : p.startsWith("~/") ? homedir() + p.slice(1) : p;
  const firstWild = expanded.search(/[*?]/);
  const literal = firstWild === -1 ? expanded : expanded.slice(0, expanded.lastIndexOf("/", firstWild));
  if (!literal) return expanded;
  try {
    return realpathSync(literal) + expanded.slice(literal.length);
  } catch {
    return expanded;
  }
}

export const allowedAt = (onlyIn: readonly string[], place: string): boolean =>
  onlyInAllows(onlyIn.map(realPattern), place, { home: homedir(), platform: process.platform });

/** The refusal, in one place, so every surface says the same thing. */
export const onlyInMessage = (label: string, onlyIn: readonly string[], place: string): string =>
  `Set "${label}" is only for ${onlyIn.join(", ")}, and this is ${place}. ` +
  `Use it from one of those folders, or change where it may be used: hush env describe "${label}" --only-in <folder>`;

export function saveLinks(hushDir: string, use: string[], opts: { confirm?: boolean } = {}): void {
  assertProjectHushDir(hushDir);
  // A set that is only for other folders is refused here, when it is linked,
  // rather than only later when a run skips it. Sets already linked are left
  // alone: tightening a set's folders must not break an unrelated edit here.
  const before = new Set(loadLinks(hushDir));
  const added = use.filter((n) => !before.has(n));
  if (added.length) {
    const place = placeOf(hushDir);
    const vaultFile = join(hushDir, "vault.json");
    const project = existsSync(vaultFile) ? Vault.open(vaultFile) : null;
    const library = openGlobal();
    for (const link of added) {
      // A group's sets are checked one by one when a run resolves them: one
      // kept for other folders is skipped then, not a reason to refuse the rest.
      const group = parseGroupLink(link);
      if (group !== null) {
        assertScopeName(group);
        continue;
      }
      const pick = parseKeyLink(link);
      if (pick) {
        if (pick.set !== LIBRARY_DEFAULT) assertScopeName(pick.set);
        assertKeyName(pick.key);
      }
      const [vault, name] = pick
        ? [library, librarySetOf(pick.set)]
        : link === LIBRARY_DEFAULT ? [library, "default"] : project?.hasSet(link) ? [project, link] : [library, link];
      const onlyIn = onlyInOf(vault, name);
      if (onlyIn && !allowedAt(onlyIn, place)) throw new ValidationError(onlyInMessage(vault!.envLabel(name), onlyIn, place));
    }
  }
  mkdirSync(hushDir, { recursive: true });
  // Order is precedence (later wins), so the file keeps the order it was
  // given — never sorted — and mentioning a set again moves it to the end,
  // which is how "hush use <set>" on an already-used set makes it win.
  // Use writeRepoFile so a committed symlink at `.hush/envs.json` can never
  // overwrite `~/.hush/policy.json` or another file outside the repository.
  writeRepoFile(linksPath(hushDir), JSON.stringify({ use: lastMentionWins(use) }, null, 2) + "\n");
  // Linking a set yourself is confirming it for this project on this machine.
  // A link hush rewrites on its own (a group renamed) says confirm: false.
  if (added.length && opts.confirm !== false) confirmLinks(hushDir, added);
}

/**
 * The ordered list of set names this project uses, floor first: "default",
 * then linked sets in the order they were added, then old (service, account)
 * pins for compatibility. Later wins, so the project's own "default" is the
 * baseline every set the person chose to use layers on top of — naming it in
 * envs.json is the one way to move it (and so to make it win).
 *
 * The use.json read is compatibility only, for a project set up before sets
 * were unified — nothing writes that file from here (loadUse's own
 * @deprecated note says the same). It can be deleted once no vault on earth
 * still has one.
 */
export function usedSets(hushDir: string | null): string[] {
  const names: string[] = [];
  if (hushDir) {
    names.push(...loadLinks(hushDir));
    for (const [service, account] of Object.entries(loadUse(hushDir))) {
      names.push(setNameFor(service, account));
    }
  }
  if (!names.includes("default")) names.unshift("default");
  return lastMentionWins(names);
}

/**
 * What this project gets of each library set, by the set's name: all of it
 * (named in the list, or through a group it is filed under), or only some of
 * its keys ("openai#OPENAI_API_KEY"). A set the project does not use is
 * absent. The plain "default" in a list is the project's own default set,
 * never the library's ("library:default"), so it is not counted here.
 */
export function libraryUse(hushDir: string | null, library: Vault | null): Map<string, true | string[]> {
  const use = new Map<string, true | string[]>();
  for (const link of usedSets(hushDir)) {
    if (link === "default") continue;
    const group = parseGroupLink(link);
    if (group !== null) {
      for (const set of setsInGroup(library, group)) use.set(set, true);
      continue;
    }
    const one = parseKeyLink(link);
    if (one) {
      const set = librarySetOf(one.set);
      const had = use.get(set);
      if (had !== true) use.set(set, [...(had ?? []), one.key]);
      continue;
    }
    use.set(librarySetOf(link), true);
  }
  return use;
}

// -------------------------------------------------------------- composition

export interface Composed {
  secrets: Record<string, string>;
  /** Every layer that contributed, in the order it was applied. */
  layers: string[];
  /** Linked sets this project names but the library does not have. */
  missing: string[];
  /**
   * Sets this project uses that this identity is not allowed to read — a
   * scoped member or a CI identity running in a project that also uses sets
   * they were never given. Skipped, and said, rather than failing the run.
   */
  unreadable: string[];
  /**
   * Sets this project uses that are limited to other folders ("only in").
   * Skipped and said; one asked for by name is refused outright instead.
   */
  blocked: { name: string; onlyIn: string[] }[];
  /**
   * Library sets this project's committed list names that nobody has
   * confirmed for this project on this machine yet. Skipped, never injected:
   * see confirmedLinks().
   */
  unconfirmed: string[];
  /**
   * Per-key API host allowlists derived from each winning set's `onlyHosts`.
   * Enforced by `prepare()` in `hush request` and `hush_request` before any
   * approval prompt or network bytes leave the machine.
   */
  hostBounds?: Record<string, string[]>;
}

// ---------------------------------------------------------- confirmations

/**
 * Which library sets each project may use, as confirmed on this machine.
 *
 * A project's list of sets (.hush/envs.json) is committed, so a teammate who
 * clones it gets the same list — and so does anyone who clones any repository
 * that carries one. Your library is yours, so the list alone does not reach
 * it: the first time a project names a library set here, you confirm it, and
 * the confirmation lives in ~/.hush, where no repository can write it. Linking
 * a set yourself (hush use, the app) counts as confirming it.
 */
const confirmationsPath = (): string => join(hushHome(), "confirmed-links.json");

function loadConfirmations(): Record<string, string[]> {
  try {
    const j = parseJson(readFileSync(confirmationsPath(), "utf8")) as Record<string, string[]>;
    return j && typeof j === "object" && !Array.isArray(j) ? j : {};
  } catch {
    return {};
  }
}

export function confirmedLinks(hushDir: string | null): Set<string> {
  if (!hushDir) return new Set();
  const list = loadConfirmations()[placeOf(hushDir)];
  return new Set(Array.isArray(list) ? list.filter((x) => typeof x === "string") : []);
}

/** Record that the person confirmed these library links for this project, on this machine. */
export function confirmLinks(hushDir: string, names: string[]): void {
  if (!names.length) return;
  const all = loadConfirmations();
  const place = placeOf(hushDir);
  all[place] = [...new Set([...(all[place] ?? []), ...names])];
  mkdirSync(hushHome(), { recursive: true, mode: 0o700 });
  writeFileAtomic(confirmationsPath(), JSON.stringify(all, null, 2) + "\n", 0o600);
}

/**
 * Everything a command should run with: the sets this project uses (see
 * usedSets(): "default" as the floor, then links, then old pins) with `extra`
 * (a `--use` flag) layered last, later wins.
 *
 * For each name, the project wins over a library set of the same name; a
 * *linked* name neither vault has is reported in `missing` rather than
 * thrown on — the expected state for a teammate who cloned the repo and has
 * not made their own copy of a global set yet, and failing the command
 * outright would tell them far less than naming what is missing. A name in
 * `extra` is different: the person just typed it, so silence about it would
 * be a lie — except "default", which an empty project simply does not have,
 * and that is not something to report either.
 */
export function composeSets(
  project: Vault | null,
  id: Opener,
  hushDir: string | null,
  extra: string[] = [],
  opts: { onlyExtra?: boolean } = {},
): Composed {
  const secrets: Record<string, string> = {};
  const hostBounds: Record<string, string[]> = {};
  const layers: string[] = [];
  const missing: string[] = [];
  const unreadable: string[] = [];
  const blocked: { name: string; onlyIn: string[] }[] = [];
  const unconfirmed: string[] = [];
  const place = placeOf(hushDir);
  const confirmed = confirmedLinks(hushDir);

  const applyLayer = (vault: Vault, setName: string, values: Record<string, string>): void => {
    const hosts = vault.envMeta(setName).onlyHosts;
    for (const [k, val] of Object.entries(values)) {
      secrets[k] = val;
      if (hosts?.length) hostBounds[k] = hosts;
      else delete hostBounds[k];
    }
  };

  const library = openGlobal();
  /**
   * A set limited to other folders: an error when the person or agent asked
   * for it by name, otherwise skipped and reported. The same rule for every
   * surface — run, request, get, export, the MCP tools — because they all
   * resolve their sets here.
   */
  const fitsHere = (vault: Vault, name: string, typedAs: string): boolean => {
    const owner = ownerOf(vault, name);
    if (owner && (!place || !sameFolder(owner, place))) {
      if (typed.has(typedAs)) throw new ValidationError(onlyInMessage(vault.envLabel(name), [owner], place));
      blocked.push({ name: vault.envLabel(name), onlyIn: [owner] });
      return false;
    }
    const onlyIn = onlyInOf(vault, name);
    if (!onlyIn || allowedAt(onlyIn, place)) return true;
    if (typed.has(typedAs)) throw new ValidationError(onlyInMessage(vault.envLabel(name), onlyIn, place));
    blocked.push({ name: vault.envLabel(name), onlyIn });
    return false;
  };
  /**
   * A project set this identity may not read: an error when the person typed
   * it (`--use prod`), otherwise skipped and reported.
   */
  const allowed = (name: string): boolean => {
    if (!project || project.canReadSet(id, name)) return true;
    if (typed.has(name)) {
      throw new ValidationError(
        `You cannot read set "${name}" in this vault. An admin can give it to you: hush team add <you> <your key> --sets ${name}`,
      );
    }
    unreadable.push(name);
    return false;
  };
  const typed = new Set(extra);
  /**
   * A library set that reached this run only through the project's committed
   * list, and that nobody has confirmed for this project here: skipped. A set
   * named for this run (`--use`, an agent's sets) is the caller's own choice,
   * and goes through the approval like everything else.
   */
  const confirmedHere = (link: string): boolean => {
    if (typed.has(link) || confirmed.has(link)) return true;
    unconfirmed.push(link);
    return false;
  };
  // Position is precedence: a name the project already uses, named again in
  // `extra`, moves to the end so it wins for this run. When `onlyExtra` is
  // set (`hush run --only-sets`), skip the project's implicit "default" and
  // linked sets so a wrapped tool or MCP server sees strictly the sets named.
  const names = lastMentionWins(opts.onlyExtra ? [...extra] : [...usedSets(hushDir), ...extra]);

  // If a cloned repo's committed `.hush/link.json` points straight at this
  // machine's global library vault, its sets are still personal library sets
  // and must go through `confirmedHere()` rather than bypassing confirmation.
  const projectIsGlobal = Boolean(project && library && sameFolder(dirname(project.path), dirname(library.path)));
  const projectOwn = projectIsGlobal ? null : project;

  for (const name of names) {
    // A group: every set filed under it now, in label order, each under the
    // same folder rules as a set used by name. The group is what was
    // confirmed for this project, so it is confirmed once.
    const group = parseGroupLink(name);
    if (group !== null) {
      const members = setsInGroup(library, group);
      if (!members.length) {
        missing.push(name);
        continue;
      }
      if (!confirmedHere(name)) continue;
      for (const set of members) {
        if (!fitsHere(library!, set, "")) continue;
        applyLayer(library!, set, library!.materialize(id, set));
        layers.push(`${globalVaultName()}:${set}`);
      }
      continue;
    }
    // One key from a library set (a key link): only that key, under the same
    // confirmation and folder rules as the whole set.
    const pick = parseKeyLink(name);
    if (pick) {
      const setName = librarySetOf(pick.set);
      if (!library?.hasSet(setName) || !library.sets().some((s) => s.name === setName && s.keys.includes(pick.key))) {
        missing.push(name);
        continue;
      }
      if (!confirmedHere(name) || !fitsHere(library, setName, name)) continue;
      applyLayer(library, setName, { [pick.key]: library.get(id, setName, pick.key) });
      layers.push(`${globalVaultName()}:${pick.set === LIBRARY_DEFAULT ? "default" : pick.set}#${pick.key}`);
      continue;
    }
    if (name === "default") {
      // Only this project's own default. The library's is opt-in, below.
      if (projectOwn?.hasSet("default") && allowed("default") && fitsHere(projectOwn, "default", "default")) {
        applyLayer(projectOwn, "default", projectOwn.materialize(id, "default"));
        layers.push("default");
      }
      continue;
    }
    if (name === LIBRARY_DEFAULT) {
      // An empty library default adds no layer, so the "using …" line stays
      // honest about what was actually injected.
      if (library?.hasSet("default")) {
        if (!confirmedHere(LIBRARY_DEFAULT)) continue;
        if (!fitsHere(library, "default", LIBRARY_DEFAULT)) continue;
        if (library.sets().some((s) => s.name === "default" && s.keys.length)) {
          applyLayer(library, "default", library.materialize(id, "default"));
          layers.push(`${globalVaultName()}:default`);
        }
      } else {
        missing.push(name);
      }
      continue;
    }
    if (projectOwn?.hasSet(name)) {
      if (!allowed(name) || !fitsHere(projectOwn, name, name)) continue;
      applyLayer(projectOwn, name, projectOwn.materialize(id, name));
      layers.push(name);
    } else if (library?.hasSet(name)) {
      if (!confirmedHere(name) || !fitsHere(library, name, name)) continue;
      applyLayer(library, name, library.materialize(id, name));
      layers.push(`${globalVaultName()}:${name}`);
    } else if (typed.has(name)) {
      // Plain names, because that is what `--use` accepts — a "main:work-fal"
      // in this list would be a name the person cannot type back.
      const known = [
        ...new Set([...(project ? project.envNames() : []), ...(library ? library.envNames() : [])]),
      ];
      throw new ValidationError(
        `No set called "${name}". You have: ${known.length ? known.join(", ") : "none yet"}.`,
      );
    } else {
      missing.push(name);
    }
  }

  return { secrets, layers, missing, unreadable, blocked, unconfirmed, ...(Object.keys(hostBounds).length ? { hostBounds } : {}) };
}

// ---------------------------------------------------------- project files

/**
 * The files every project's .hush/ carries besides the vault: what git must
 * never see (the audit log, a loose identity, and the leftovers an older hush
 * wrote next to them — a `pending/` directory and `*.local.json` grants) and
 * what it must never try to merge (a vault is re-sealed as a whole, so a
 * textual merge of two versions is a corrupt vault).
 */
export function writeProjectDotfiles(hushDir: string): void {
  assertProjectHushDir(hushDir);
  mkdirSync(hushDir, { recursive: true });
  const gitignore = join(hushDir, ".gitignore");
  // "wx": only ever created, never written through something already there —
  // a dangling link a repository committed at the name reads as "missing" to
  // existsSync, and an ordinary write would create its target.
  const createOnly = (path: string, text: string) => {
    try {
      writeFileSync(path, text, { flag: "wx" });
    } catch { /* there already, or not ours to write */ }
  };
  createOnly(gitignore, ["audit.log", "audit.log.*", "pending/", "*.local.json", "identity", "*.lock", "*.tmp", "merge-conflicts.json", ""].join("\n"));
  createOnly(join(hushDir, ".gitattributes"), ["vault.json -merge", "use.json -merge", ""].join("\n"));
}

/**
 * A project's own vault, made the first time it needs one — a project secret,
 * a teammate — and not before: a folder that only uses library sets has no
 * business carrying key material. Returns whether this call created it, so
 * the caller can say so once.
 */
export function ensureProjectVault(
  hushDir: string,
  member: Parameters<typeof Vault.create>[2],
  vaultName: string,
): { vault: Vault; created: boolean } {
  const path = join(hushDir, "vault.json");
  writeProjectDotfiles(hushDir);
  if (existsSync(path)) return { vault: Vault.open(path), created: false };
  return { vault: Vault.create(path, vaultName, member), created: true };
}

// ------------------------------------------------------------- suggestions

export interface Suggestion {
  /** Sets to use, in the order to add them — later wins, so the order matters. */
  picks: string[];
  /** Keys with more than one equally good candidate: the person decides. */
  ambiguous: { key: string; options: string[] }[];
  /** Keys no set provides. */
  uncovered: string[];
  /** key → the picked set that will provide it. */
  provider: Record<string, string>;
}

/**
 * Which sets a folder should use, given the variable names its code
 * references and the sets on offer (usually the library). Greedy by coverage:
 * the set covering the most still-needed keys is picked first, so "Acme
 * Production" (three of the keys) beats "Work fal" (one of them) for the key
 * they share. A tie at the top — "Personal fal" and "Work fal" both offering
 * only FAL_KEY — is not guessed at: those keys are reported as ambiguous and
 * the person picks, which is the whole point of naming sets.
 */
export function suggestSets(needed: string[], sets: { name: string; keys: string[] }[]): Suggestion {
  const remaining = new Set(needed);
  const picks: string[] = [];
  const provider: Record<string, string> = {};
  const ambiguous: Suggestion["ambiguous"] = [];
  const candidates = [...sets].sort((a, b) => a.name.localeCompare(b.name));

  for (;;) {
    const scored = candidates
      .filter((s) => !picks.includes(s.name))
      .map((s) => ({ s, covers: s.keys.filter((k) => remaining.has(k)) }))
      .filter((x) => x.covers.length);
    if (!scored.length) break;
    const best = Math.max(...scored.map((x) => x.covers.length));
    const top = scored.filter((x) => x.covers.length === best);
    if (top.length > 1) {
      let contestedThisRound = 0;
      for (const key of [...remaining]) {
        const options = top.filter((x) => x.covers.includes(key)).map((x) => x.s.name);
        if (options.length > 1) {
          ambiguous.push({ key, options });
          remaining.delete(key);
          contestedThisRound++;
        }
      }
      // Keys only one of the tied sets offers are still decidable by coverage
      // on the next pass, once the contested keys are out of the count.
      if (contestedThisRound) continue;
      // The tie was only in total coverage count, not in any actual key: the
      // scan above just proved every remaining key has at most one provider
      // among `top`, so their covered keys are disjoint and none of this is a
      // real choice — take them all. Checking cumulative `ambiguous.length`
      // here (as this used to) breaks two ways: a three-way tie over disjoint
      // keys with no ambiguity yet (ambiguous.length === 0) fell through to
      // `break` and reported perfectly coverable keys as `uncovered`; the same
      // tie arriving after an earlier, unrelated ambiguity (ambiguous.length
      // > 0 already) instead skipped the break and looped on this exact state
      // forever, since nothing here changes `remaining`.
      for (const { s, covers } of top) {
        picks.push(s.name);
        for (const key of covers) {
          provider[key] = s.name;
          remaining.delete(key);
        }
      }
      continue;
    }
    const pick = top[0];
    picks.push(pick.s.name);
    for (const key of pick.covers) {
      provider[key] = pick.s.name;
      remaining.delete(key);
    }
  }

  return { picks, ambiguous, uncovered: [...remaining], provider };
}

/** One line per set, for `hush env` and the UI. */
export interface LibrarySet {
  name: string;
  label: string;
  description?: string;
  whenToUse?: string;
  source?: string;
  /** Folders it may be used in; absent means anywhere. */
  onlyIn?: string[];
  /** API hosts this set's secrets may be sent to; absent means any host policy allows. */
  onlyHosts?: string[];
  /** The group it is filed under, if any. */
  group?: string;
  /** The project it belongs to, when it is kept only there: not one of your global keys. */
  project?: string;
  keys: string[];
}

export function librarySets(): LibrarySet[] {
  const library = openGlobal();
  if (!library) return [];
  return library
    .sets()
    // Every vault is born with an empty "default". In a project that is the
    // environment you work in; in the library it is an entry nobody created,
    // with no name and nothing in it, sitting at the top of a list of things
    // you did create. It appears the moment it has anything in it. (A set
    // with a "/" in its name — an old "service account" — is listed like any
    // other; it was never anything but a name someone chose.)
    .filter((s) => !(s.name === "default" && s.keys.length === 0 && !s.description && !s.whenToUse))
    .map((s) => ({
      name: s.name,
      label: s.label,
      description: s.description,
      whenToUse: s.whenToUse,
      source: s.source,
      ...(s.onlyIn ? { onlyIn: s.onlyIn } : {}),
      ...(s.group && !s.project ? { group: s.group } : {}),
      ...(s.project ? { project: s.project } : {}),
      keys: s.keys,
    }));
}

export type { EnvMeta };
