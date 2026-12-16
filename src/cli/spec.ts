/**
 * Declarative CLI metadata:
 *   - Per-command boolean flags (so `parseArgs` never swallows positional
 *     arguments like `hush push --again KEY` or `hush init --global mylib`).
 *   - Per-command `--help` rendering (`hush <cmd> --help`, `hush help <cmd>`).
 *   - Levenshtein typo suggestions for unknown commands.
 *   - Shell completion script generation for zsh, bash, fish, pwsh, and nu (#15).
 */
import { bold, dim } from "./output.ts";

export interface CommandSpec {
  summary: string;
  usage: string[];
  subcommands?: string[];
  flags?: string[];
  /** Flags that take NO value on this command (in addition to global booleans). */
  boolFlags?: string[];
  /** Global boolean flags that actually take a value on THIS command. */
  valueFlags?: string[];
}

/** Flags that are strictly boolean everywhere unless listed in `valueFlags`. */
const GLOBAL_BOOL_FLAGS = [
  "help",
  "h",
  "all",
  "json",
  "strict",
  "yes",
  "y",
  "dry-run",
  "again",
  "hosts",
  "list",
  "copy",
  "age",
  "create",
  "force",
  "enclave",
  "pq",
  "global",
  "library",
  "project",
  "overwrite",
  "no-open",
  "no-qr",
  "qr-invert",
  "no-tls",
  "local",
  "phone",
  "web",
  "web-approvals",
  "install",
  "uninstall",
  "tailnet",
  "without-approval",
  "off",
  "only-sets",
  "agents",
  "fix",
  "transcripts",
  "names",
  "shell",
  "include",
  "apply",
  "anywhere",
  "none",
  "ungroup",
  "deploy",
  "push",
  "no-push",
  "no-use",
  "reset",
  "skip",
] as const;

export const COMMAND_SPECS: Record<string, CommandSpec> = {
  add: {
    summary: "Save secrets from a file, KEY=value pairs, or a known service.",
    usage: ["hush add <file>", "hush add KEY=value [KEY=value…]", "hush add <service> [--to <set>]"],
    flags: ["--as", "--to", "--library", "--project", "--overwrite", "--description", "--when", "--group", "--no-use"],
  },
  use: {
    summary: "Choose which sets this project uses, in order (later wins).",
    usage: ["hush use <set> [<set>…]", "hush use", "hush use --not <set>"],
    flags: ["--not"],
  },
  run: {
    summary: "Run a command with secrets injected into its environment and redacted from output.",
    usage: [
      "hush run [--use <set>…] [--only KEY…] [--exclude KEY…] -- <cmd>",
      "hush run --only-sets --use <set> -- <cmd>",
      "hush run --materialize KEY -- <cmd>",
      "hush run --stdin KEY -- <cmd>",
      "hush run --from <broker> -- <cmd>",
    ],
    flags: ["--use", "--env", "--only", "--exclude", "--only-sets", "--materialize", "--stdin", "--from"],
  },
  dev: {
    summary: "Run a package.json script with this project's secrets injected.",
    usage: ["hush dev [script] [--use <set>…]"],
    flags: ["--use", "--only", "--exclude"],
  },
  ls: {
    summary: "List library sets, project sets, and keys.",
    usage: ["hush ls [<set>] [--age] [--json]"],
    flags: ["--age", "--json"],
  },
  rm: {
    summary: "Remove a key or an entire set.",
    usage: ["hush rm <KEY> [--from <set>]", "hush rm <set> [--yes]"],
    flags: ["--from", "--yes"],
  },
  ui: {
    summary: "Open the local web UI to manage vaults, sets, team, and policy.",
    usage: ["hush ui [--port <n>] [--no-open] [--vault <name>]"],
    flags: ["--port", "--no-open", "--vault"],
  },
  team: {
    summary: "Manage vault recipients, roles, set scopes, and vault signatures.",
    usage: [
      "hush team ls",
      "hush team add <name> <pk> [--sets a,b]",
      "hush team rm <name> [--from <set>]",
      "hush team accept | reject | sign | verify <name>",
    ],
    subcommands: ["ls", "add", "rm", "accept", "reject", "sign", "verify"],
    flags: ["--sets", "--from", "--role"],
  },
  start: {
    summary: "Interactive walkthrough to set up hush in this project.",
    usage: ["hush start"],
  },
  init: {
    summary: "Create a new vault in this folder (or a global library).",
    usage: ["hush init [name] [--pq] [--global]"],
    flags: ["--pq", "--global", "--force"],
  },
  id: {
    summary: "Show or create this machine's hush identity (X25519, Secure Enclave, or post-quantum X-Wing).",
    usage: ["hush id [--create] [--enclave] [--pq] [--force]"],
    flags: ["--create", "--enclave", "--pq", "--force"],
  },
  import: {
    summary: "Import another tool's export (dotenv, json, 1password, infisical, bitwarden, vault, aws).",
    usage: ["hush import <file|-> --as <set> [--format dotenv|json|1password|infisical|bitwarden|vault|aws] [--key <NAME>]"],
    flags: ["--as", "--format", "--key", "--library", "--project", "--overwrite", "--dry-run", "--description", "--when"],
  },
  push: {
    summary: "Push secrets directly to hosting providers via their CLIs on stdin.",
    usage: [
      "hush push <KEY>… --to <host> [--target <name>] [--env <name>] [--as <NAME>] [--dry-run]",
      "hush push --again [<KEY>…]",
      "hush push --hosts | --list",
    ],
    flags: ["--to", "--target", "--env", "--as", "--from", "--use", "--deploy", "--dry-run", "--again", "--hosts", "--list"],
  },
  request: {
    summary: "Make an HTTP request with $KEY substituted from the vault and redacted from output.",
    usage: ["hush request [METHOD] <url> [--header 'Name: $KEY'] [--data @file] [--substitute body,query] [--include]"],
    flags: ["--header", "--data", "--substitute", "--include", "--use"],
  },
  get: {
    summary: "Reveal a single secret value (asks for approval when required).",
    usage: ["hush get <KEY> [--from <set>] [--copy]"],
    flags: ["--from", "--use", "--copy"],
  },
  export: {
    summary: "Write plaintext secrets out (last resort; prefer `hush run`).",
    usage: ["hush export [--format env|json|shell|fish] [--out .env] [--names]"],
    flags: ["--format", "--shell", "--out", "--names", "--use"],
  },
  env: {
    summary: "Rename, describe, scope, move, or group secret sets.",
    usage: [
      "hush env rename <old> <new>",
      "hush env describe <set> [--description <t>] [--when <t>] [--only-in <glob>] [--anywhere]",
      "hush env move <KEY>… --to <set>",
      "hush env global <set> | here <set> | group <set> <group>",
    ],
    subcommands: ["rename", "describe", "move", "global", "here", "group"],
    flags: ["--description", "--when", "--only-in", "--anywhere", "--only-hosts", "--any-host", "--to", "--from", "--group", "--none", "--rename", "--ungroup"],
  },
  global: {
    summary: "Show, choose, or create your personal cross-project library vault.",
    usage: ["hush global [<vault>|--create]"],
    flags: ["--create"],
  },
  link: {
    summary: "Point this repository at an existing vault file.",
    usage: ["hush link <vault> [--env <set>]"],
    flags: ["--env"],
  },
  ci: {
    summary: "Create a scoped CI identity that can read only specified sets.",
    usage: ["hush ci create <name> --sets a,b"],
    subcommands: ["create"],
    flags: ["--sets"],
  },
  exposed: {
    summary: "List keys that a removed team member could still use and where to rotate them.",
    usage: ["hush exposed"],
  },
  "rotate-secret": {
    summary: "Guided closed-loop rotation: show provider URL, save new value, and re-push to hosts.",
    usage: ["hush rotate-secret <KEY> [--from <set>] [--push] [--no-push]"],
    flags: ["--from", "--push", "--no-push"],
  },
  rotate: {
    summary: "Generate a fresh vault DEK and re-encrypt all values.",
    usage: ["hush rotate"],
  },
  level: {
    summary: "Show where this project sits on the security ladder.",
    usage: ["hush level [--json]"],
    flags: ["--json"],
  },
  status: {
    summary: "Unified security posture, post-quantum status, paired approvers, and doctor summary.",
    usage: ["hush status [--json]"],
    flags: ["--json"],
  },
  secure: {
    summary: "Climb the next rung of the security ladder (or upgrade to post-quantum hush/v4).",
    usage: [
      "hush secure",
      "hush secure --pq",
      "hush secure approval [--for 30m] [--off]",
      "hush secure --biometry | --hardware | --keychain | --no-plaintext | --floor",
    ],
    subcommands: ["approval", "biometry", "hardware", "keychain", "no-plaintext", "floor", "pq"],
    boolFlags: ["biometry", "hardware", "approval", "keychain", "no-plaintext", "floor", "pq"],
    flags: ["--pq", "--for", "--off", "--snooze", "--biometry", "--hardware", "--approval", "--keychain", "--no-plaintext", "--floor"],
  },
  biometry: {
    summary: "Set up, check, or test Touch ID / Face ID / Windows Hello approval gating.",
    usage: ["hush biometry [status|setup|test]"],
    subcommands: ["status", "setup", "test"],
  },
  age: {
    summary: "Configure a hardware-backed age identity (YubiKey / Secure Enclave / TPM).",
    usage: ["hush age"],
  },
  approvals: {
    summary: "Pair phones (WebAuthn passkeys) or laptops (relay) to approve remote/headless actions.",
    usage: [
      "hush approvals pair --phone [--port 8789] [--notify-url <url>] [--qr-invert]",
      "hush approvals pair --relay <url> [--for <login>] [--qr-invert]",
      "hush approvals accept <code>",
      "hush approvals listen [--web] [--biometry required|preferred|off] [--install|--uninstall]",
      "hush approvals ls | rm <name>",
    ],
    subcommands: ["pair", "accept", "listen", "ls", "rm"],
    valueFlags: ["biometry"],
    flags: ["--phone", "--web", "--relay", "--port", "--host", "--no-tls", "--local", "--for", "--name", "--notify-url", "--biometry", "--install", "--uninstall", "--no-qr", "--qr-invert", "--timeout", "--wait"],
  },
  devices: {
    summary: "Trusted devices mesh: pair computers or phones, sync encrypted global keys, and bio-auth once to unlock across LAN, Tailscale, ZeroTier, Twingate, or HTTPS tunnels.",
    usage: [
      "hush devices [ls] [--json]",
      "hush devices pair [--phone] [--name <name>] [--tailnet-only] [--tunnel <https://...>]",
      "hush devices join <hushdev1:...> [--name <name>]",
      "hush devices sync [<name>]",
      "hush devices unlock [--for 15m]",
      "hush devices lock",
      "hush devices serve [--install|--uninstall] [--tailnet-only] [--tunnel <https://...>]",
      "hush devices policy [--remote-unlock on|off] [--tailnet-only on|off] [--tunnel <https://...|off>] [--notify-url <url|off>]",
      "hush devices rm <name>",
    ],
    subcommands: ["ls", "pair", "join", "sync", "unlock", "lock", "serve", "policy", "rm"],
    flags: ["--json", "--phone", "--port", "--host", "--name", "--allow-lan", "--tailnet-only", "--tunnel", "--no-tls", "--no-daemon", "--no-qr", "--qr-invert", "--for", "--install", "--uninstall", "--remote-unlock", "--notify-url"],
  },
  relay: {
    summary: "Run the zero-knowledge sealed approval mailbox relay.",
    usage: ["hush relay serve [--port 8787] [--host 127.0.0.1]"],
    subcommands: ["serve"],
    flags: ["--port", "--host"],
  },
  serve: {
    summary: "Run the Tailnet MCP & lease broker (with automatic /approve WebAuthn PWA when TLS is active).",
    usage: ["hush serve --tailnet --sets <set>[,<set>…] [--allow <login|tag:name>] [--port 8788] [--web-approvals]"],
    flags: ["--tailnet", "--sets", "--allow", "--port", "--no-tls", "--without-approval", "--web-approvals", "--notify-url"],
  },
  lease: {
    summary: "Enroll this machine for short-lived encrypted leases from a Tailnet broker.",
    usage: ["hush lease enroll <broker>"],
    subcommands: ["enroll"],
    flags: ["--name"],
  },
  tailnet: {
    summary: "Generate or apply Tailscale ACL grants for a hush broker.",
    usage: ["hush tailnet grant --to <target> --sets <set>[,<set>…] [--apply]"],
    subcommands: ["grant"],
    flags: ["--to", "--sets", "--apply"],
  },
  verify: {
    summary: "Check vault signatures, decryption, and anti-rollback trust state.",
    usage: ["hush verify [--env <set>]"],
    flags: ["--env"],
  },
  audit: {
    summary: "Inspect or hash-chain-verify the project's audit log.",
    usage: ["hush audit [verify]"],
    subcommands: ["verify"],
  },
  doctor: {
    summary: "Diagnose identity, keychain, post-quantum, biometry, and vault health.",
    usage: ["hush doctor [--json] [--strict]"],
    flags: ["--json", "--strict"],
  },
  setup: {
    summary: "Show setup progress and next steps (human or `--json` for coding agents).",
    usage: ["hush setup [--json] [--skip <step>] [--reset]"],
    flags: ["--json", "--skip", "--reset"],
  },
  scan: {
    summary: "Scan codebase references, plaintext agent configs, or saved agent transcripts.",
    usage: ["hush scan [dir]", "hush scan --agents [--fix]", "hush scan --transcripts"],
    flags: ["--agents", "--fix", "--transcripts"],
  },
  schema: {
    summary: "Generate or validate `.env.schema` without ever reading secret values.",
    usage: ["hush schema init [--force] [--out .env.schema]", "hush schema check"],
    subcommands: ["init", "check"],
    flags: ["--force", "--out"],
  },
  diff: {
    summary: "Show a structural, zero-value diff of `.hush/vault.json` against git.",
    usage: ["hush diff [ref]"],
  },
  "diff-driver": {
    summary: "Git textconv diff driver for readable `.hush/vault.json` diffs.",
    usage: ["hush diff-driver --install", "hush diff-driver <file>"],
    flags: ["--install"],
  },
  "git-hook": {
    summary: "Pre-commit guard blocking staged plaintext `.env` files and broken vaults/schemas.",
    usage: ["hush git-hook --install [--force]", "hush git-hook --uninstall", "hush git-hook check"],
    subcommands: ["check"],
    flags: ["--install", "--uninstall", "--force"],
  },
  merge: {
    summary: "Inspect or resolve a git merge conflict on `.hush/vault.json` key by key.",
    usage: ["hush merge [status|pick]"],
    subcommands: ["status", "pick"],
  },
  "merge-driver": {
    summary: "Install or run the git custom merge driver for `.hush/vault.json`.",
    usage: ["hush merge-driver --install"],
    flags: ["--install"],
  },
  "install-mcp": {
    summary: "Register the hush MCP server with detected coding agents.",
    usage: ["hush install-mcp [--yes]"],
    flags: ["--yes"],
  },
  "install-skill": {
    summary: "Install the hush agent skill instructions.",
    usage: ["hush install-skill [--global]"],
    flags: ["--global"],
  },
  hook: {
    summary: "Print a shell cd-hook (zsh, bash, fish, pwsh, nu).",
    usage: ["hush hook <zsh|bash|fish|pwsh|nu>"],
    subcommands: ["zsh", "bash", "fish", "pwsh", "nu"],
  },
  "hook-env": {
    summary: "Single-spawn environment payload used internally by `hush hook`.",
    usage: ["hush hook-env <zsh|bash|fish|pwsh|nu>"],
    subcommands: ["zsh", "bash", "fish", "pwsh", "nu"],
  },
  root: {
    summary: "Print the project root directory hush would act on.",
    usage: ["hush root"],
  },
  completion: {
    summary: "Generate shell completion script for zsh, bash, fish, PowerShell, or Nushell.",
    usage: ["hush completion <zsh|bash|fish|pwsh|nu>"],
    subcommands: ["zsh", "bash", "fish", "pwsh", "nu"],
  },
  mcp: {
    summary: "Start the hush stdio MCP server for coding agents.",
    usage: ["hush mcp"],
  },
};

const ALIAS_TO_CANONICAL: Record<string, string> = {
  list: "ls",
  remove: "rm",
  exec: "run",
  set: "add",
  account: "ls",
  accounts: "ls",
  envs: "ls",
};

export function booleanFlagsFor(command: string): ReadonlySet<string> {
  const canon = ALIAS_TO_CANONICAL[command] ?? command;
  const spec = COMMAND_SPECS[canon];
  const out = new Set<string>(GLOBAL_BOOL_FLAGS);
  if (spec?.boolFlags) for (const f of spec.boolFlags) out.add(f);
  if (spec?.valueFlags) for (const f of spec.valueFlags) out.delete(f);
  return out;
}

export function renderCommandHelp(command: string): string | null {
  const canon = ALIAS_TO_CANONICAL[command] ?? command;
  const spec = COMMAND_SPECS[canon];
  if (!spec) return null;
  const lines: string[] = [
    `${bold(`hush ${canon}`)} — ${spec.summary}`,
    "",
    bold("Usage:"),
    ...spec.usage.map((u) => `  ${u}`),
  ];
  if (spec.subcommands?.length) {
    lines.push("", bold("Subcommands:"), `  ${spec.subcommands.join(", ")}`);
  }
  if (spec.flags?.length) {
    lines.push("", bold("Flags:"), `  ${spec.flags.join("  ")}`);
  }
  lines.push("", dim("Run `hush help --all` for every command."));
  return lines.join("\n") + "\n";
}

function levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => i);
  for (let j = 1; j <= n; j++) {
    let prev = dp[0];
    dp[0] = j;
    for (let i = 1; i <= m; i++) {
      const cur = dp[i];
      dp[i] = Math.min(dp[i] + 1, dp[i - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
  }
  return dp[m];
}

export function suggestCommand(input: string, candidates: readonly string[]): string | null {
  let best: string | null = null;
  let bestDist = 3;
  const lower = input.toLowerCase();
  for (const c of candidates) {
    const d = levenshtein(lower, c.toLowerCase());
    if (d < bestDist) {
      bestDist = d;
      best = c;
    }
  }
  return best;
}

export type CompletionShell = "zsh" | "bash" | "fish" | "pwsh" | "nu";

export function generateCompletion(shell: CompletionShell): string {
  const commands = Object.keys(COMMAND_SPECS).sort();
  if (shell === "bash") {
    const subCases = commands
      .map((c) => {
        const words = [...(COMMAND_SPECS[c].subcommands ?? []), ...(COMMAND_SPECS[c].flags ?? [])].join(" ");
        return words ? `    ${c}) COMPREPLY=( $(compgen -W "${words}" -- "$cur") ); return ;;` : "";
      })
      .filter(Boolean)
      .join("\n");
    return `# hush bash completion — eval "$(hush completion bash)"
_hush_completions() {
  local cur="\${COMP_WORDS[COMP_CWORD]}"
  local cmd="\${COMP_WORDS[1]}"
  if [[ \${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${commands.join(" ")}" -- "$cur") )
    return
  fi
  case "$cmd" in
${subCases}
  esac
}
complete -F _hush_completions hush
`;
  }

  if (shell === "zsh") {
    const descLines = commands
      .map((c) => `    '${c}:${COMMAND_SPECS[c].summary.replace(/'/g, "'\\''")}'`)
      .join("\n");
    const subCases = commands
      .map((c) => {
        const words = [...(COMMAND_SPECS[c].subcommands ?? []), ...(COMMAND_SPECS[c].flags ?? [])];
        return words.length ? `      ${c}) _values 'option' ${words.map((w) => `'${w}'`).join(" ")} ;;` : "";
      })
      .filter(Boolean)
      .join("\n");
    return `#compdef hush
# hush zsh completion — eval "$(hush completion zsh)"
_hush() {
  local -a commands
  commands=(
${descLines}
  )
  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi
  case "$words[2]" in
${subCases}
  esac
}
compdef _hush hush
`;
  }

  if (shell === "fish") {
    const lines = ["# hush fish completion — hush completion fish | source"];
    for (const c of commands) {
      const desc = COMMAND_SPECS[c].summary.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
      lines.push(`complete -c hush -n '__fish_use_subcommand' -a '${c}' -d '${desc}'`);
      for (const s of COMMAND_SPECS[c].subcommands ?? []) {
        lines.push(`complete -c hush -n '__fish_seen_subcommand_from ${c}' -a '${s}'`);
      }
      for (const f of COMMAND_SPECS[c].flags ?? []) {
        const long = f.replace(/^--/, "");
        lines.push(`complete -c hush -n '__fish_seen_subcommand_from ${c}' -l '${long}'`);
      }
    }
    return lines.join("\n") + "\n";
  }

  if (shell === "pwsh") {
    const mapEntries = commands
      .map((c) => {
        const words = [...(COMMAND_SPECS[c].subcommands ?? []), ...(COMMAND_SPECS[c].flags ?? [])]
          .map((w) => `'${w}'`)
          .join(", ");
        return `  '${c}' = @(${words})`;
      })
      .join("\n");
    return `# hush PowerShell completion — hush completion pwsh | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName hush -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $tokens = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
  $subs = @{
${mapEntries}
  }
  if ($tokens.Count -le 2) {
    $subs.Keys | Where-Object { $_ -like "$wordToComplete*" } | Sort-Object | ForEach-Object {
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
    return
  }
  $cmd = $tokens[1]
  if ($subs.ContainsKey($cmd)) {
    $subs[$cmd] | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
  }
}
`;
  }

  // Nushell
  const nuLines = ["# hush Nushell completion — hush completion nu | save -f ~/.config/nushell/hush.nu"];
  for (const c of commands) {
    const flags = (COMMAND_SPECS[c].flags ?? []).map((f) => `  ${f}`).join("\n");
    nuLines.push(`export extern "hush ${c}" [\n${flags ? flags + "\n" : ""}  ...args: string\n]`);
  }
  return nuLines.join("\n\n") + "\n";
}
