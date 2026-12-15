/**
 * `hush hook` (the shell hook), `hush hook-env` (single-spawn helper used by
 * `hush hook`), and `hush root`.
 */
import { audit, resolveVaultPath } from "../vault.ts";
import { requireIdentity } from "../identity.ts";
import { composeSets } from "../library.ts";
import { checkScopes } from "../policy.ts";
import { requestApproval } from "../approval.ts";
import { toFishExports, toShellExports } from "../run.ts";
import { type Args } from "../cli/args.ts";
import { ctxLoose, dieOnApproval, policyFor } from "../cli/context.ts";
import { confirmLibraryLinks } from "../cli/sets.ts";
import { die, out, warn } from "../cli/output.ts";

const KNOWN_SHELLS = new Set(["zsh", "bash", "fish", "powershell", "pwsh", "nu"]);

const quoteSh = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;
const quoteFish = (s: string): string => `'${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;

export async function cmdHook(a: Args): Promise<void> {
  const rawShell = (a._[0] || "zsh").toLowerCase();
  if (!KNOWN_SHELLS.has(rawShell)) {
    die(`Unknown shell "${a._[0]}".`, "Supported shells: zsh, bash, fish, powershell (pwsh), nu.");
  }
  const shell = rawShell === "powershell" ? "pwsh" : rawShell;

  warn("The shell hook exports secrets into your interactive shell, so every process you");
  warn("launch from it — including your coding agent — inherits them. `hush run` is safer.");
  process.stderr.write("\n");

  if (shell === "pwsh") {
    out(`function global:_hush_unload {
  if ($env:HUSH_LOADED_KEYS) {
    foreach ($k in ($env:HUSH_LOADED_KEYS -split ' ')) { if ($k) { Remove-Item -Path "Env:$k" -ErrorAction SilentlyContinue } }
    Remove-Item Env:HUSH_LOADED_KEYS, Env:HUSH_LOADED_DIR -ErrorAction SilentlyContinue
  }
}
function global:_hush_hook {
  $json = (hush hook-env pwsh 2>$null | Out-String)
  if ($LASTEXITCODE -ne 0 -or -not $json.Trim()) { _hush_unload; return }
  $data = ($json | ConvertFrom-Json)
  if (-not $data.root) { _hush_unload; return }
  if ($data.root -eq $env:HUSH_LOADED_DIR) { return }
  _hush_unload
  $data.secrets.PSObject.Properties | ForEach-Object { Set-Item -Path "Env:$($_.Name)" -Value $_.Value }
  $env:HUSH_LOADED_DIR = $data.root
  $env:HUSH_LOADED_KEYS = ($data.keys -join ' ')
}
if (-not $global:_hush_prompt) { $global:_hush_prompt = $function:prompt }
function global:prompt { _hush_hook; & $global:_hush_prompt }
_hush_hook`);
    return;
  }

  if (shell === "nu") {
    out(`def --env _hush_unload [] {
  let keys = ($env.HUSH_LOADED_KEYS? | default "" | split row " " | where {|key| $key != ""})
  for key in $keys { hide-env --ignore-errors $key }
  hide-env --ignore-errors HUSH_LOADED_KEYS HUSH_LOADED_DIR
}
def --env _hush_hook [] {
  let res = (hush hook-env nu | complete)
  if $res.exit_code != 0 or ($res.stdout | str trim) == "" { _hush_unload; return }
  let data = ($res.stdout | from json)
  let root = ($data.root? | default "")
  let loaded = ($env.HUSH_LOADED_DIR? | default "")
  if $root == $loaded { return }
  _hush_unload
  if $root == "" { return }
  let keys = ($data.keys | where {|name| $name =~ '^[A-Za-z_][A-Za-z0-9_]*$'})
  let safe_secrets = ($keys | reduce --fold {} {|name, acc| $acc | upsert $name ($data.secrets | get $name)})
  load-env $safe_secrets
  $env.HUSH_LOADED_DIR = $root
  $env.HUSH_LOADED_KEYS = ($keys | str join " ")
}
$env.config.hooks.env_change.PWD = (
  $env.config.hooks.env_change.PWD?
  | default []
  | append {|before, after| _hush_hook}
)
_hush_hook`);
    return;
  }

  if (shell === "fish") {
    out(`function _hush_unload
  if set -q HUSH_LOADED_KEYS
    for k in (string split " " -- $HUSH_LOADED_KEYS)
      test -n "$k"; and set -e $k
    end
    set -e HUSH_LOADED_KEYS HUSH_LOADED_DIR
  end
end

function _hush_hook --on-variable PWD
  set -l script (hush hook-env fish 2>/dev/null | string collect)
  if test $pipestatus[1] -ne 0
    return
  end
  if test -z "$script"
    _hush_unload
    return
  end
  if string match -q -- "# unchanged" "$script"
    return
  end
  _hush_unload
  printf '%s\\n' "$script" | source
end
_hush_hook`);
    return;
  }

  const SPLIT = shell === "bash" ? "$HUSH_LOADED_KEYS" : "${=HUSH_LOADED_KEYS}";
  out(`_hush_unload() {
  if [ -n "$HUSH_LOADED_KEYS" ]; then
    for k in ${SPLIT}; do unset "$k"; done
    unset HUSH_LOADED_KEYS HUSH_LOADED_DIR
  fi
}
_hush_hook() {
  local script
  script="$(hush hook-env ${shell} 2>/dev/null)" || return 0
  if [ -z "$script" ]; then
    _hush_unload
    return 0
  fi
  [ "$script" = "# unchanged" ] && return 0
  _hush_unload
  eval "$script"
}`);
  if (shell === "bash") {
    out(`if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
  PROMPT_COMMAND=("_hush_hook" "\${PROMPT_COMMAND[@]}")
elif [ -n "\${PROMPT_COMMAND:-}" ]; then
  PROMPT_COMMAND="_hush_hook;\${PROMPT_COMMAND}"
else
  PROMPT_COMMAND="_hush_hook"
fi`);
  } else {
    out("autoload -U add-zsh-hook && add-zsh-hook chpwd _hush_hook");
  }
  out("_hush_hook");
}

/**
 * Single-spawn backend for `hush hook`: resolves the project root, checks if
 * `HUSH_LOADED_DIR` already matches, and emits the full shell payload (secrets
 * + HUSH_LOADED_DIR + HUSH_LOADED_KEYS) in one process instead of three.
 */
export async function cmdHookEnv(a: Args): Promise<void> {
  const rawShell = (a._[0] || "zsh").toLowerCase();
  if (!KNOWN_SHELLS.has(rawShell)) {
    die(`Unknown shell "${a._[0]}".`, "Supported shells: zsh, bash, fish, powershell (pwsh), nu.");
  }
  const shell = rawShell === "powershell" ? "pwsh" : rawShell;
  const loc = resolveVaultPath(process.cwd());
  if (!loc) {
    if (shell === "pwsh" || shell === "nu") out(JSON.stringify({ root: "", keys: [], secrets: {} }));
    return;
  }
  const root = loc.hushDir.replace(/[/\\]\.hush$/, "");
  if (process.env.HUSH_LOADED_DIR === root && shell !== "pwsh" && shell !== "nu") {
    out("# unchanged");
    return;
  }

  const loose = ctxLoose(a);
  const id = requireIdentity();
  const compose = () => composeSets(loose.vault, id, loose.hushDir, []);
  const { secrets, layers } = await confirmLibraryLinks(loose.hushDir, compose(), compose, false);

  const policy = policyFor(loose.hushDir);
  if (policy) {
    checkScopes(policy, layers);
    if (policy.requireApproval.includes("reveal")) {
      const ap = await requestApproval(loose.hushDir, {
        action: "reveal",
        summary: `Shell hook export (${Object.keys(secrets).length} secret(s))`,
        detail: [`Using sets:  ${layers.join(", ") || "(none)"}`, `Folder:  ${root}`],
        scope: `reveal:hook-env:${layers.join("+")}`,
        ttlSeconds: policy.approvalTtlSeconds,
        timeoutMs: Math.max(1, policy.approvalTimeoutSeconds) * 1000,
        biometry: policy.biometry,
        sessionGrant: false,
      });
      dieOnApproval(ap, "hook-env");
    }
  }

  const keys = Object.keys(secrets).sort();
  audit(loose.hushDir, { actor: "cli", action: "export", layers, format: `hook-${shell}`, to: "stdout" });

  if (shell === "pwsh" || shell === "nu") {
    out(JSON.stringify({ root, keys, secrets }));
    return;
  }
  if (shell === "fish") {
    const body = toFishExports(secrets);
    process.stdout.write(
      `${body}set -gx HUSH_LOADED_DIR ${quoteFish(root)}\nset -gx HUSH_LOADED_KEYS ${quoteFish(keys.join(" "))}\n`,
    );
    return;
  }
  const body = toShellExports(secrets);
  process.stdout.write(
    `${body}export HUSH_LOADED_DIR=${quoteSh(root)}\nexport HUSH_LOADED_KEYS=${quoteSh(keys.join(" "))}\n`,
  );
}

export async function cmdRoot(): Promise<void> {
  const loc = resolveVaultPath(process.cwd());
  if (!loc) process.exit(1);
  out(loc.hushDir.replace(/[/\\]\.hush$/, ""));
}
