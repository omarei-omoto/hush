/**
 * `hush git-hook --install | --uninstall | check` — local pre-commit guard.
 *
 * Blocks committing:
 *   1. Plaintext `.env` / `.env.*` files (excluding `.env.example`, `.env.sample`,
 *      `.env.template`, `.env.schema`).
 *   2. Broken, conflict-marked, or invalid `.hush/vault.json`.
 *   3. Syntactically invalid `.env.schema`.
 */
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parseJson } from "../json.ts";
import { parseSchema } from "../schema.ts";
import { type Args, bool } from "../cli/args.ts";
import { bold, die, dim, green, info, red } from "../cli/output.ts";

const HOOK_MARKER = "# hush-git-hook-v1";
const ALLOWED_ENV_NAMES = new Set([".env.example", ".env.sample", ".env.template", ".env.schema", ".env.dist"]);

export function isPlaintextEnvFile(path: string): boolean {
  const base = basename(path).toLowerCase();
  if (ALLOWED_ENV_NAMES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.");
}

export interface HookCheckProblem {
  file: string;
  reason: string;
}

export function checkStagedFiles(files: readonly string[], readContent: (file: string) => string): HookCheckProblem[] {
  const problems: HookCheckProblem[] = [];
  for (const file of files) {
    if (isPlaintextEnvFile(file)) {
      problems.push({
        file,
        reason: `plaintext env file staged for commit — store it with \`hush add ${file}\` and keep it in .gitignore`,
      });
      continue;
    }
    if (file === ".hush/vault.json" || file.endsWith("/.hush/vault.json")) {
      const raw = readContent(file);
      if (/^<<<<<<<\s/m.test(raw) || /^=======$/m.test(raw) || /^>>>>>>>\s/m.test(raw)) {
        problems.push({ file, reason: "contains unresolved git conflict markers — run `hush merge`" });
        continue;
      }
      try {
        const parsed = parseJson(raw) as Record<string, unknown>;
        if (!parsed || typeof parsed !== "object" || typeof parsed.scheme !== "string" || !parsed.recipients || !parsed.envs) {
          problems.push({ file, reason: "is not a valid hush vault structure" });
        }
      } catch (e) {
        problems.push({ file, reason: `invalid JSON (${(e as Error).message})` });
      }
      continue;
    }
    if (basename(file) === ".env.schema") {
      try {
        parseSchema(readContent(file), file);
      } catch (e) {
        problems.push({ file, reason: `invalid schema (${(e as Error).message})` });
      }
    }
  }
  return problems;
}

function gitRoot(cwd: string): string {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    die("Not inside a git repository.");
  }
}

export async function cmdGitHook(a: Args): Promise<void> {
  const root = gitRoot(process.cwd());
  const hookPath = join(root, ".git", "hooks", "pre-commit");

  if (bool(a, "install")) {
    mkdirSync(join(root, ".git", "hooks"), { recursive: true });
    const script = `#!/bin/sh
${HOOK_MARKER}
exec hush git-hook check
`;
    try {
      writeFileSync(hookPath, script, { mode: 0o755, flag: bool(a, "force") ? "w" : "wx" });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") {
        let cur = "";
        try {
          cur = readFileSync(hookPath, "utf8");
        } catch { /* ignore */ }
        if (cur.includes(HOOK_MARKER)) {
          info(`${green("✓")} hush pre-commit hook is already installed (${hookPath})`);
          return;
        }
        die(
          `A pre-commit hook already exists at ${hookPath}.`,
          "Add `hush git-hook check` to it manually, or pass --force to replace it.",
        );
      }
      throw e;
    }
    chmodSync(hookPath, 0o755);
    info(`${green("✓")} installed pre-commit guard at ${bold(hookPath)}`);
    info(dim("  Blocks staged plaintext .env files, broken .hush/vault.json, and invalid .env.schema."));
    return;
  }

  if (bool(a, "uninstall")) {
    let cur: string;
    try {
      cur = readFileSync(hookPath, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return info(dim("No pre-commit hook installed."));
      throw e;
    }
    if (!cur.includes(HOOK_MARKER)) {
      die(`${hookPath} was not installed by hush — leaving it untouched.`);
    }
    unlinkSync(hookPath);
    info(`${green("✓")} removed hush pre-commit hook`);
    return;
  }

  const sub = a._[0] ?? "check";
  if (sub !== "check") die(`Unknown: hush git-hook ${sub}`, "Usage: hush git-hook --install | --uninstall | check");

  const stagedRaw = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  const staged = stagedRaw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const problems = checkStagedFiles(staged, (f) =>
    execFileSync("git", ["show", `:${f}`], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }),
  );

  if (problems.length) {
    process.stderr.write(red("✗ hush pre-commit check blocked this commit:\n"));
    for (const p of problems) {
      process.stderr.write(`  ${bold(p.file)}: ${p.reason}\n`);
    }
    process.exit(1);
  }
  info(`${green("✓")} staged files passed hush pre-commit checks`);
}
