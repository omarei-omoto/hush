/**
 * Work out which environment variables a codebase actually needs.
 *
 * This is what makes `hush` able to provision a repo without anyone writing a
 * manifest: read the source, read the example files, take the union.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, extname } from "node:path";

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
  "vendor", "target", "__pycache__", ".venv", "venv", "coverage", ".turbo",
  ".cache", "tmp", ".hush", "Pods", ".gradle",
]);

const SCAN_EXT = new Set([
  ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
  ".py", ".rb", ".go", ".rs", ".java", ".kt", ".php", ".cs", ".ex", ".exs", ".swift", ".dart",
  ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml",
]);

const EXAMPLE_FILES = [
  ".env.example", ".env.sample", ".env.template", ".env.schema", ".env.defaults", ".env.dist",
];

const MAX_FILE_BYTES = 512 * 1024;

/** Matchers across the languages people actually put secrets in. */
const PATTERNS: RegExp[] = [
  /process\.env\.([A-Z_][A-Z0-9_]{2,})/g,                       // JS/TS
  /process\.env\[\s*["'`]([A-Z_][A-Z0-9_]{2,})["'`]\s*\]/g,
  /import\.meta\.env\.([A-Z_][A-Z0-9_]{2,})/g,                  // Vite
  /Deno\.env\.get\(\s*["'`]([A-Z_][A-Z0-9_]{2,})["'`]/g,
  /Bun\.env\.([A-Z_][A-Z0-9_]{2,})/g,
  /os\.environ(?:\.get)?[\[(]\s*["']([A-Z_][A-Z0-9_]{2,})["']/g, // Python
  /os\.getenv\(\s*["']([A-Z_][A-Z0-9_]{2,})["']/g,
  /ENV\[\s*["']([A-Z_][A-Z0-9_]{2,})["']\s*\]/g,                 // Ruby
  /os\.Getenv\(\s*"([A-Z_][A-Z0-9_]{2,})"/g,                     // Go
  /std::env::var(?:_os)?\(\s*"([A-Z_][A-Z0-9_]{2,})"/g,          // Rust
  /System\.getenv\(\s*"([A-Z_][A-Z0-9_]{2,})"/g,                 // Java/Kotlin
  /Environment\.GetEnvironmentVariable\(\s*"([A-Z_][A-Z0-9_]{2,})"/g, // C#
  /ProcessInfo\.processInfo\.environment\[\s*"([A-Z_][A-Z0-9_]{2,})"\s*\]/g, // Swift
  /Platform\.environment\[\s*["']([A-Z_][A-Z0-9_]{2,})["']\s*\]/g,      // Dart / Flutter
  /\b(?:String|bool|int)\.fromEnvironment\(\s*["']([A-Z_][A-Z0-9_]{2,})["']/g,
  /System\.(?:get_env|fetch_env!?)\(\s*"([A-Z_][A-Z0-9_]{2,})"/g,         // Elixir
  /getenv\(\s*["']([A-Z_][A-Z0-9_]{2,})["']/g,                   // PHP/C
  /\$\{?([A-Z_][A-Z0-9_]{2,})\}?/g,                              // shell / compose (noisy, filtered below)
];

/** Shell-ish `$VAR` matches sweep up a lot of noise; only trust them in env-ish files. */
const SHELL_PATTERN_INDEX = PATTERNS.length - 1;

/** Names that show up everywhere and are supplied by the OS, not by you. */
const AMBIENT = new Set([
  "PATH", "HOME", "USER", "SHELL", "PWD", "OLDPWD", "LANG", "LC_ALL", "TERM",
  "TMPDIR", "TZ", "EDITOR", "HOSTNAME", "CI", "NODE_ENV", "PYTHONPATH",
  "GOPATH", "GOROOT", "JAVA_HOME", "RUST_LOG", "DEBUG", "PORT", "HOST",
  "LOGNAME", "SHLVL", "IFS", "PS1", "RANDOM", "UID", "EUID", "BASH_VERSION",
]);

export interface Usage {
  name: string;
  /** Repo-relative locations, capped for readability. */
  sites: string[];
  /** True when it came from a .env.example-style file rather than source. */
  declared: boolean;
}

/**
 * How much of a tree one scan may look at. A scan runs where someone happens
 * to be standing, and that is not always a project: `hush ui` opened from the
 * home folder walked all of ~/Library and the page stayed blank for minutes.
 * Past either limit the walk stops and says so, rather than finishing late.
 */
export interface ScanLimits {
  /** Directory entries looked at, files and folders together. */
  maxEntries: number;
  /** Wall-clock budget for the walk and the reads, in milliseconds. */
  deadlineMs: number;
}

export const SCAN_LIMITS: ScanLimits = { maxEntries: 60_000, deadlineMs: 5_000 };

interface WalkState {
  seen: number;
  max: number;
  until: number;
  truncated: boolean;
}

function walk(dir: string, root: string, out: string[], st: WalkState, depth = 0): void {
  if (depth > 12 || st.truncated) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    // The clock is read every 256 entries, not every one: cheap, and still
    // well inside the budget's resolution.
    if (++st.seen > st.max || ((st.seen & 255) === 0 && Date.now() > st.until)) {
      st.truncated = true;
      return;
    }
    if (e.name.startsWith(".") && !e.name.startsWith(".env")) {
      if (e.name !== ".github") continue;
    }
    if (SKIP_DIRS.has(e.name)) continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      walk(full, root, out, st, depth + 1);
      if (st.truncated) return;
    } else if (e.isFile()) {
      if (SCAN_EXT.has(extname(e.name)) || e.name.startsWith(".env") || e.name === "Dockerfile") {
        try {
          if (statSync(full).size <= MAX_FILE_BYTES) out.push(full);
        } catch {
          /* unreadable, skip */
        }
      }
    }
  }
}

/**
 * Parse a `.env`-shaped file into name -> value. Values are ignored by scan().
 *
 * A repeated key used to be dropped in silence, with the later value quietly
 * winning. Callers that care (imports, `hush add`) pass `onDuplicate` so the
 * person sees which line was discarded.
 */
export function parseEnvFile(
  text: string,
  onDuplicate?: (name: string) => void,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq < 1) continue;
    const name = line.slice(0, eq).replace(/^export\s+/, "").trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) continue;
    let value = line.slice(eq + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      // Double quotes carry escapes, the way dotenv defines them. Anything
      // written by toEnvFile() must come back byte-identical.
      value = value.slice(1, -1).replace(/\\(.)/g, (_, ch: string) =>
        ch === "n" ? "\n" : ch === "r" ? "\r" : ch === "t" ? "\t" : ch,
      );
    } else if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) {
      value = value.slice(1, -1); // single quotes are literal
    }
    if (name in out) onDuplicate?.(name);
    out[name] = value;
  }
  return out;
}

export interface ScanResult {
  usages: Usage[];
  /** The walk hit a limit, so `usages` covers only part of the tree. */
  truncated: boolean;
}

export function scanRepo(root: string, limits: ScanLimits = SCAN_LIMITS): Usage[] {
  return scanTree(root, limits).usages;
}

/** scanRepo, saying whether the whole tree was covered. */
export function scanTree(root: string, limits: ScanLimits = SCAN_LIMITS): ScanResult {
  const st: WalkState = { seen: 0, max: limits.maxEntries, until: Date.now() + limits.deadlineMs, truncated: false };
  const files: string[] = [];
  walk(root, root, files, st);

  const found = new Map<string, Usage>();
  const note = (name: string, site: string, declared: boolean) => {
    if (AMBIENT.has(name)) return;
    const existing = found.get(name);
    if (existing) {
      if (existing.sites.length < 5 && !existing.sites.includes(site)) existing.sites.push(site);
      existing.declared ||= declared;
    } else {
      found.set(name, { name, sites: [site], declared });
    }
  };

  for (const [n, file] of files.entries()) {
    // Reading is most of the cost in a big tree, so it shares the deadline.
    if ((n & 63) === 63 && Date.now() > st.until) {
      st.truncated = true;
      break;
    }
    const rel = file.startsWith(root) ? file.slice(root.length + 1) : file;
    const base = basename(rel);
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }

    if (EXAMPLE_FILES.includes(base)) {
      for (const name of Object.keys(parseEnvFile(text))) note(name, rel, true);
      continue;
    }

    const envish = base.startsWith(".env") || base === "Dockerfile" ||
      /docker-compose|\.ya?ml$|\.sh$|\.bash$/.test(base);

    PATTERNS.forEach((pattern, i) => {
      if (i === SHELL_PATTERN_INDEX && !envish) return;
      pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pattern.exec(text))) note(m[1], rel, false);
    });
  }

  return { usages: [...found.values()].sort((a, b) => a.name.localeCompare(b.name)), truncated: st.truncated };
}

export interface Reconciliation {
  needed: Usage[];
  satisfied: string[];
  missing: Usage[];
  /** In the vault but not referenced anywhere — candidates for cleanup. */
  unused: string[];
}

export function reconcile(usages: Usage[], vaultKeys: string[]): Reconciliation {
  const have = new Set(vaultKeys);
  const satisfied: string[] = [];
  const missing: Usage[] = [];
  for (const u of usages) {
    if (have.has(u.name)) satisfied.push(u.name);
    else missing.push(u);
  }
  const referenced = new Set(usages.map((u) => u.name));
  const unused = vaultKeys.filter((k) => !referenced.has(k));
  return { needed: usages, satisfied, missing, unused };
}

/** Read by nearly every program, and never kept in a secrets manager. */
const ORDINARY_VARS = new Set([
  "NODE_ENV", "PORT", "HOST", "HOSTNAME", "CI", "HOME", "PATH", "PWD", "USER", "SHELL", "TERM", "LANG", "LC_ALL", "TZ",
  "DEBUG", "VERBOSE", "LOG_LEVEL", "ENV", "ENVIRONMENT", "APP_ENV", "TMPDIR", "EDITOR", "BASE_URL", "PUBLIC_URL",
  "SITE_URL", "APP_URL", "VERCEL", "VERCEL_ENV", "VERCEL_URL", "NEXT_RUNTIME", "GITHUB_ACTIONS", "RUNNER_OS",
  "PYTHONPATH", "JAVA_HOME", "NODE_OPTIONS",
]);
const SECRET_WORDS = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|DSN|PRIVATE|CERT|SALT|SIGNING|WEBHOOK)/;
const CONNECTION_STRING = /^((DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|AMQP|RABBITMQ|KAFKA|SUPABASE|NEON|TURSO|ELASTIC|CLICKHOUSE)(_[A-Z0-9]+)?_(URL|URI))$|_DATABASE_URL$/;

/** Does a variable's name say it holds a credential? Names only: nothing here looks at a value. */
export function looksLikeSecret(name: string): boolean {
  if (ORDINARY_VARS.has(name) || name.startsWith("npm_")) return false;
  return SECRET_WORDS.test(name) || CONNECTION_STRING.test(name);
}
