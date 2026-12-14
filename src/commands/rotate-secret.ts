/**
 * `hush rotate-secret <KEY>` — guided closed-loop secret rotation:
 *   1. Locates the set holding `<KEY>` (project vault or library).
 *   2. Prints the provider's key-rotation dashboard URL when known.
 *   3. Prompts for the new value on hidden stdin (never argv).
 *   4. Re-seals `<KEY>` in the vault (clearing any `exposed` flag) and audits.
 *   5. Checks `pushesFor(root)` and optionally runs `hush push --again <KEY>`
 *      so every hosting provider gets the rotated credential too.
 */
import { audit, isValidKeyName, type Vault } from "../vault.ts";
import { requireIdentity } from "../identity.ts";
import { openGlobal, usedSets } from "../library.ts";
import { rotationUrl } from "../services.ts";
import { pushesFor } from "../push.ts";
import { requestApproval } from "../approval.ts";
import { type Args, bool, str } from "../cli/args.ts";
import { ctxLoose, dieOnApproval, policyFor } from "../cli/context.ts";
import { confirm, promptSecret } from "../cli/prompts.ts";
import { bold, cyan, die, dim, green, info, yellow } from "../cli/output.ts";
import { cmdPush } from "./push.ts";

export async function cmdRotateSecret(a: Args): Promise<void> {
  const key = a._[0];
  if (!key) die("Which key do you want to rotate?", "Usage: hush rotate-secret <KEY> [--from <set>] [--push]");
  if (!isValidKeyName(key)) die(`Invalid variable name: "${key}".`);

  const loose = ctxLoose(a);
  const id = requireIdentity();
  const policy = policyFor(loose.hushDir);
  if (policy?.denyKeys.includes(key)) die(`Policy forbids access to ${key}.`);

  const library = openGlobal();
  const explicitSet = str(a, "from");

  let targetVault: Vault | null = null;
  let targetSet: string | null = null;
  let whereLabel = "";

  if (explicitSet) {
    if (loose.vault?.hasSet(explicitSet) && loose.vault.has(explicitSet, key)) {
      targetVault = loose.vault;
      targetSet = explicitSet;
      whereLabel = `project set "${explicitSet}"`;
    } else if (library?.hasSet(explicitSet) && library.has(explicitSet, key)) {
      targetVault = library;
      targetSet = explicitSet;
      whereLabel = `library set "${explicitSet}"`;
    } else {
      die(`No key "${key}" found in set "${explicitSet}".`);
    }
  } else {
    // Search project sets first, then library sets used by this project.
    if (loose.vault) {
      for (const s of loose.vault.sets()) {
        if (loose.vault.has(s.name, key)) {
          targetVault = loose.vault;
          targetSet = s.name;
          whereLabel = `project set "${s.name}"`;
          break;
        }
      }
    }
    if (!targetVault && library) {
      for (const s of usedSets(loose.hushDir)) {
        if (library.hasSet(s) && library.has(s, key)) {
          targetVault = library;
          targetSet = s;
          whereLabel = `library set "${s}"`;
          break;
        }
      }
    }
    if (!targetVault || !targetSet) {
      die(`Could not find "${key}" in this project's vault or linked library sets.`, "Pass --from <set> if it lives in another set.");
    }
  }

  if (policy?.requireApproval.includes("add")) {
    const ap = await requestApproval(loose.hushDir, {
      action: "add",
      summary: `Rotate ${key} in ${whereLabel}`,
      detail: [`Key: ${key}`, `Set: ${targetSet}`],
      scope: `add:rotate-secret:${targetSet}:${key}`,
      ttlSeconds: policy.approvalTtlSeconds,
      timeoutMs: Math.max(1, policy.approvalTimeoutSeconds) * 1000,
      biometry: policy.biometry,
      sessionGrant: false,
    });
    dieOnApproval(ap, "rotate-secret");
  }

  info(bold(`Rotating ${key}`) + dim(` (${whereLabel})`));
  const url = rotationUrl(key);
  if (url) {
    info(`  Generate a replacement at:  ${cyan(url)}`);
  }
  const value = await promptSecret(`New value for ${key}`, true);
  if (!value) die("Empty value — rotation cancelled.");

  targetVault.set(id, targetSet, key, value);
  targetVault.save();
  audit(loose.hushDir, { actor: "cli", action: "rotate-secret", key, set: targetSet });
  info(`${green("✓")} updated ${bold(key)} in ${whereLabel}`);

  const stalePushes = pushesFor(loose.root).filter((r) => r.key === key);
  if (!stalePushes.length) return;

  info("");
  info(yellow(`  ${key} was previously pushed to ${stalePushes.length} destination(s):`));
  for (const p of stalePushes) {
    info(dim(`    → ${p.host}${p.target ? ` (${p.target})` : ""}${p.env ? ` [${p.env}]` : ""}`));
  }

  if (bool(a, "no-push")) {
    info(dim(`  When ready, sync hosts with:  hush push --again ${key}`));
    return;
  }

  const shouldPush = bool(a, "push") || (process.stdin.isTTY && (await confirm(`Push the new ${key} to those destination(s) now?`)));
  if (shouldPush) {
    await cmdPush({ _: [key], rest: [], flags: { again: true } });
  } else {
    info(dim(`  Run when ready:  hush push --again ${key}`));
  }
}
