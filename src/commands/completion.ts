/**
 * `hush completion <zsh|bash|fish|pwsh|nu>` — shell completions (#15).
 * Generated purely from the command spec; never touches any vault or secret.
 */
import { type Args } from "../cli/args.ts";
import { die, out } from "../cli/output.ts";
import { generateCompletion, type CompletionShell } from "../cli/spec.ts";

const SHELLS: CompletionShell[] = ["zsh", "bash", "fish", "pwsh", "nu"];

export async function cmdCompletion(a: Args): Promise<void> {
  const raw = (a._[0] ?? "").toLowerCase();
  const shell = raw === "powershell" ? "pwsh" : raw;
  if (!SHELLS.includes(shell as CompletionShell)) {
    die(
      shell ? `Unknown shell "${raw}".` : "Which shell?",
      "Usage: hush completion <zsh|bash|fish|pwsh|nu>",
    );
  }
  out(generateCompletion(shell as CompletionShell).trimEnd());
}
