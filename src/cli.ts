#!/usr/bin/env node
/**
 * hush — envelope-encrypted team secrets your agent can use but never read.
 */
import { existsSync, realpathSync } from "node:fs";
import { dirname, join, resolve as resolvePath, sep } from "node:path";
import { resolveVaultPath, namedVaultPath, setTrustHook, withoutControls } from "./vault.ts";
import { serveMcp } from "./mcp.ts";
import { serveUi } from "./ui.ts";
import { VERSION } from "./version.ts";
import { verifyTrust, recordTrusted, isTrustError } from "./integrity.ts";
import { type Args, bool, parseArgs, str } from "./cli/args.ts";
import { cmdInit } from "./commands/init.ts";
import { cmdId } from "./commands/id.ts";
import { cmdAdd, cmdSet } from "./commands/add.ts";
import { cmdStart } from "./commands/start.ts";
import { cmdImport } from "./commands/import.ts";
import { cmdAccounts, cmdEnvs, cmdLs } from "./commands/ls.ts";
import { cmdUse } from "./commands/use.ts";
import { cmdPush } from "./commands/push.ts";
import { cmdGet } from "./commands/get.ts";
import { cmdRm } from "./commands/rm.ts";
import { cmdExport } from "./commands/export.ts";
import { cmdDev, cmdRun, runPassThrough } from "./commands/run.ts";
import { cmdRequest } from "./commands/request.ts";
import { cmdScan } from "./commands/scan.ts";
import { cmdRotate, cmdTeam } from "./commands/team.ts";
import { cmdLink } from "./commands/link.ts";
import { cmdEnv } from "./commands/env.ts";
import { cmdGlobal } from "./commands/global.ts";
import { cmdInstallMcp, cmdInstallSkill } from "./commands/agents.ts";
import { cmdBiometry, cmdLevel, cmdSecure } from "./commands/secure.ts";
import { cmdVerify } from "./commands/verify.ts";
import { cmdAudit } from "./commands/audit.ts";
import { cmdAge } from "./commands/age.ts";
import { cmdHook, cmdHookEnv, cmdRoot } from "./commands/hook.ts";
import { cmdDoctor } from "./commands/doctor.ts";
import { cmdMerge, cmdMergeDriver } from "./commands/merge.ts";
import { cmdCi } from "./commands/ci.ts";
import { cmdExposed } from "./commands/exposed.ts";
import { cmdApprovals, cmdRelay } from "./commands/approvals.ts";
import { cmdDevices } from "./commands/devices.ts";
import { cmdServe } from "./commands/serve.ts";
import { cmdLease } from "./commands/lease.ts";
import { cmdTailnet } from "./commands/tailnet.ts";
import { cmdSetup } from "./commands/setup.ts";
import { cmdCompletion } from "./commands/completion.ts";
import { cmdStatus } from "./commands/status.ts";
import { cmdSchema } from "./commands/schema.ts";
import { cmdDiff, cmdDiffDriver } from "./commands/diff.ts";
import { cmdRotateSecret } from "./commands/rotate-secret.ts";
import { cmdGitHook } from "./commands/git-hook.ts";
import { bold, cyan, die, dim, out, red } from "./cli/output.ts";
import { FULL_HELP, SHORT_HELP } from "./cli/help.ts";
import { booleanFlagsFor, renderCommandHelp, suggestCommand } from "./cli/spec.ts";
import { onPath } from "./cli/programs.ts";

// --------------------------------------------------------------------- main

const COMMANDS: Record<string, (a: Args) => Promise<void>> = {
  init: cmdInit,
  id: cmdId,
  set: cmdSet,
  add: cmdAdd,
  start: cmdStart,
  import: cmdImport,
  accounts: cmdAccounts,
  account: cmdAccounts,
  use: cmdUse,
  get: cmdGet,
  ls: cmdLs,
  list: cmdLs,
  rm: cmdRm,
  remove: cmdRm,
  export: cmdExport,
  run: cmdRun,
  exec: cmdRun,
  request: cmdRequest,
  push: cmdPush,
  dev: cmdDev,
  scan: cmdScan,
  team: cmdTeam,
  rotate: cmdRotate,
  link: cmdLink,
  envs: cmdEnvs,
  env: cmdEnv,
  global: cmdGlobal,
  "install-mcp": cmdInstallMcp,
  "install-skill": cmdInstallSkill,
  biometry: cmdBiometry,
  level: cmdLevel,
  verify: cmdVerify,
  audit: cmdAudit,
  secure: cmdSecure,
  age: cmdAge,
  hook: cmdHook,
  "hook-env": cmdHookEnv,
  root: cmdRoot,
  doctor: cmdDoctor,
  status: cmdStatus,
  schema: cmdSchema,
  diff: cmdDiff,
  "diff-driver": cmdDiffDriver,
  "rotate-secret": cmdRotateSecret,
  "git-hook": cmdGitHook,
  completion: cmdCompletion,
  merge: cmdMerge,
  ci: cmdCi,
  exposed: cmdExposed,
  approvals: cmdApprovals,
  devices: cmdDevices,
  relay: cmdRelay,
  serve: cmdServe,
  lease: cmdLease,
  tailnet: cmdTailnet,
  setup: cmdSetup,
  "merge-driver": cmdMergeDriver,
};

/** The repository containing `start` (the nearest folder with a .git), and HUSH_HOME when it lies inside it. */
function hushHomeInsideRepo(start: string): { home: string; repo: string } | null {
  if (!process.env.HUSH_HOME) return null;
  // Links resolved, including for a HUSH_HOME not made yet: its nearest
  // existing folder is resolved and the rest appended (/var and
  // /private/var are one place on macOS).
  const real = (p: string): string => {
    const abs = resolvePath(p);
    try {
      return realpathSync(abs);
    } catch {
      const up = dirname(abs);
      return up === abs ? abs : join(real(up), abs.slice(up.length + (up.endsWith(sep) ? 0 : 1)));
    }
  };
  let dir = real(start);
  for (;;) {
    if (existsSync(join(dir, ".git"))) break;
    const up = dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  const home = real(process.env.HUSH_HOME);
  return home === dir || home.startsWith(dir + sep) ? { home, repo: dir } : null;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const command = argv[0];

  // Every decryption this process makes — the CLI, `hush mcp`, `hush ui` —
  // first checks the vault is one a person on this machine accepted (V-1).
  setTrustHook({
    verify: (view) => {
      for (const n of verifyTrust(view)) process.stderr.write(dim(`hush: ${n}\n`));
    },
    record: (view) => recordTrusted(view),
  });

  // HUSH_HOME holds your key, your library and your policy floor, so it can
  // never be a folder inside the repository you are working in: a cloned
  // project could set it for the MCP server through a committed .mcp.json and
  // hand hush a floor of its own choosing.
  const homeInRepo = hushHomeInsideRepo(process.cwd());
  if (homeInRepo) {
    process.stderr.write(
      red(`hush: HUSH_HOME (${withoutControls(homeInRepo.home)}) is inside the repository at ${withoutControls(homeInRepo.repo)}.`) +
        "\n  It holds your key and your policy floor, so it has to live outside any project. Unset it, or point it elsewhere.\n",
    );
    process.exit(1);
  }

  if (!command || command === "--help" || command === "-h") {
    // In a folder nobody has set up, the eight-command screen is still a wall
    // of text to someone who has never used this. One line that names the way
    // in, and only there: once a folder is set up the pointer is noise.
    let fresh = false;
    try {
      const loc = resolveVaultPath(process.cwd());
      fresh = !loc || (!existsSync(loc.vaultPath) && !existsSync(join(loc.hushDir, "envs.json")));
    } catch {
      fresh = false;
    }
    process.stdout.write(
      fresh
        ? `${bold("New here?")} Run ${cyan("hush start")} and it walks you through it.\n\n${SHORT_HELP}`
        : SHORT_HELP,
    );
    return;
  }
  if (command === "help") {
    const topic = argv[1];
    if (topic === "--all") {
      process.stdout.write(FULL_HELP);
      return;
    }
    if (topic && !topic.startsWith("-")) {
      const specific = renderCommandHelp(topic);
      if (specific) {
        process.stdout.write(specific);
        return;
      }
    }
    process.stdout.write(SHORT_HELP);
    return;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    return out(VERSION);
  }
  if (command === "mcp") {
    if (argv[1] === "--help" || argv[1] === "-h") {
      process.stdout.write(renderCommandHelp("mcp") ?? SHORT_HELP);
      return;
    }
    return serveMcp();
  }
  if (command === "ui") {
    const a = parseArgs(argv.slice(1), booleanFlagsFor("ui"));
    if (bool(a, "help") || bool(a, "h")) {
      process.stdout.write(renderCommandHelp("ui") ?? SHORT_HELP);
      return;
    }
    const namedUi = str(a, "vault");
    if (namedUi) process.env.HUSH_VAULT = /[/\\]/.test(namedUi) ? resolvePath(namedUi) : namedVaultPath(namedUi);
    const portRaw = str(a, "port");
    let port: number | undefined;
    if (portRaw !== undefined) {
      port = Number(portRaw);
      if (!Number.isInteger(port) || port < 0 || port > 65535) die(`Invalid port: "${portRaw}".`, "Pass a number between 0 and 65535.");
    }
    return serveUi({ port, open: !bool(a, "no-open") });
  }

  const handler = COMMANDS[command];
  if (handler) {
    const parsed = parseArgs(argv.slice(1), booleanFlagsFor(command));
    if ((bool(parsed, "help") || bool(parsed, "h")) && !parsed.rest.length) {
      const specific = renderCommandHelp(command);
      if (specific) {
        process.stdout.write(specific);
        return;
      }
    }
    // `--vault personal` targets a named vault in ~/.hush/vaults, from anywhere.
    const named = str(parsed, "vault");
    if (named) process.env.HUSH_VAULT = /[/\\]/.test(named) ? resolvePath(named) : namedVaultPath(named);
    await handler(parsed);
    return;
  }

  // Pass-through: `hush npm run dev`, `hush python app.py`, … run exactly as
  // `hush run -- …` would. Only reached once every built-in and known command
  // above has already failed to match, so a real hush command always wins
  // over a same-named program on PATH.
  if (!command.startsWith("-") && onPath(command)) {
    return runPassThrough(argv);
  }

  const hint = suggestCommand(command, [...Object.keys(COMMANDS), "mcp", "ui", "help", "version"]);
  die(`Unknown command: ${command}`, hint ? `Did you mean \`hush ${hint}\`? Run \`hush help\` for commands.` : "Run `hush help`.");
}

main().catch((e) => {
  if (isTrustError(e)) {
    // Several lines, and the last two are the way out: printed as a block
    // rather than one red paragraph.
    const [first, ...rest] = withoutControls(e.message).split("\n");
    process.stderr.write(red(`✗ ${first}`) + "\n");
    for (const line of rest) process.stderr.write(`${line}\n`);
    process.exit(1);
  }
  die(e instanceof Error ? e.message : String(e));
});
