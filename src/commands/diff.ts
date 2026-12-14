/**
 * `hush diff` and `hush diff-driver` — human-readable structural diffs of
 * `.hush/vault.json` (scheme, members, roles, sets, folder rules, key names &
 * generations) without ever printing ciphertext noise or decrypting values.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseJson } from "../json.ts";
import { resolveVaultPath, type VaultFile } from "../vault.ts";
import { type Args, bool } from "../cli/args.ts";
import { bold, cyan, die, dim, green, info, out, red, yellow } from "../cli/output.ts";

/** Render a vault JSON into a sorted, deterministic, zero-value structural view for git textconv. */
export function formatVaultForDiff(raw: string): string {
  let v: VaultFile;
  try {
    v = parseJson(raw) as VaultFile;
  } catch (e) {
    return `# invalid vault JSON: ${(e as Error).message}\n`;
  }
  if (!v || typeof v !== "object" || typeof v.scheme !== "string" || !v.recipients || !v.envs) {
    return "# not a hush vault file\n";
  }

  const lines: string[] = [
    `vault: ${v.name}`,
    `scheme: ${v.scheme}`,
    `dek.generation: ${v.dek?.generation ?? 0}`,
    "",
    "[recipients]",
  ];

  const recipients = Object.entries(v.recipients).sort(([, a], [, b]) => a.name.localeCompare(b.name));
  for (const [fp, r] of recipients) {
    const scope = r.sets?.length ? ` sets=${[...r.sets].sort().join(",")}` : " sets=*";
    const type = r.type ?? "x25519";
    lines.push(`  ${r.name} (${r.role}, ${type}, ${fp}${scope})`);
  }

  const envs = Object.keys(v.envs).sort();
  for (const env of envs) {
    const meta = v.meta?.[env];
    const metaBits: string[] = [];
    if (meta?.label && meta.label !== env) metaBits.push(`label=${JSON.stringify(meta.label)}`);
    if (meta?.onlyIn?.length) metaBits.push(`onlyIn=${JSON.stringify([...meta.onlyIn].sort())}`);
    if (meta?.project) metaBits.push(`project=${JSON.stringify(meta.project)}`);
    if (meta?.description) metaBits.push(`description=${JSON.stringify(meta.description)}`);
    lines.push("", `[set:${env}]${metaBits.length ? " " + metaBits.join(" ") : ""}`);

    const entries = Object.entries(v.envs[env] ?? {}).sort(([a], [b]) => a.localeCompare(b));
    for (const [k, rec] of entries) {
      const exp = rec.exposed?.length ? " EXPOSED" : "";
      lines.push(`  ${k}  gen=${rec.gen}  updated=${rec.updatedAt}${exp}`);
    }
  }
  return lines.join("\n") + "\n";
}

export interface VaultDiffSummary {
  schemeChanged?: { from: string; to: string };
  dekChanged?: { from: number; to: number };
  membersAdded: string[];
  membersRemoved: string[];
  keysAdded: string[];
  keysRemoved: string[];
  keysUpdated: string[];
  rulesChanged: string[];
}

export function diffVaultFiles(before: VaultFile, after: VaultFile): VaultDiffSummary {
  const outDiff: VaultDiffSummary = {
    membersAdded: [],
    membersRemoved: [],
    keysAdded: [],
    keysRemoved: [],
    keysUpdated: [],
    rulesChanged: [],
  };
  if (before.scheme !== after.scheme) outDiff.schemeChanged = { from: before.scheme, to: after.scheme };
  if (before.dek.generation !== after.dek.generation) {
    outDiff.dekChanged = { from: before.dek.generation, to: after.dek.generation };
  }

  const bMembers = new Map(Object.entries(before.recipients));
  const aMembers = new Map(Object.entries(after.recipients));
  for (const [fp, r] of aMembers) {
    if (!bMembers.has(fp)) outDiff.membersAdded.push(`${r.name} (${r.role}, ${r.type ?? "x25519"})`);
  }
  for (const [fp, r] of bMembers) {
    if (!aMembers.has(fp)) outDiff.membersRemoved.push(`${r.name} (${r.role}, ${r.type ?? "x25519"})`);
  }

  const allEnvs = new Set([...Object.keys(before.envs), ...Object.keys(after.envs)]);
  for (const env of [...allEnvs].sort()) {
    const bSec = before.envs[env] ?? {};
    const aSec = after.envs[env] ?? {};
    const allKeys = new Set([...Object.keys(bSec), ...Object.keys(aSec)]);
    for (const k of [...allKeys].sort()) {
      const label = `${env}/${k}`;
      if (!(k in bSec)) outDiff.keysAdded.push(label);
      else if (!(k in aSec)) outDiff.keysRemoved.push(label);
      else if (bSec[k].ct !== aSec[k].ct || bSec[k].updatedAt !== aSec[k].updatedAt || bSec[k].gen !== aSec[k].gen) {
        outDiff.keysUpdated.push(label);
      }
    }
    const bOnly = JSON.stringify([...(before.meta?.[env]?.onlyIn ?? [])].sort());
    const aOnly = JSON.stringify([...(after.meta?.[env]?.onlyIn ?? [])].sort());
    if (bOnly !== aOnly) outDiff.rulesChanged.push(`${env}: onlyIn ${bOnly} → ${aOnly}`);
  }
  return outDiff;
}

export async function cmdDiffDriver(a: Args): Promise<void> {
  if (bool(a, "install")) {
    const root = process.cwd();
    const attrsPath = join(root, ".gitattributes");
    const line = ".hush/vault.json diff=hush";
    const existing = existsSync(attrsPath) ? readFileSync(attrsPath, "utf8") : "";
    if (!existing.split(/\r?\n/).some((l) => l.trim() === line)) {
      const sep = existing && !existing.endsWith("\n") ? "\n" : "";
      writeFileSync(attrsPath, existing + sep + line + "\n", "utf8");
    }
    try {
      execFileSync("git", ["config", "diff.hush.textconv", "hush diff-driver"], { cwd: root, stdio: "pipe" });
    } catch (e) {
      die(`Could not configure git diff driver: ${(e as Error).message}`);
    }
    info(`${green("✓")} installed git vault diff driver`);
    info(dim("  .gitattributes: .hush/vault.json diff=hush"));
    info(dim("  git config:     diff.hush.textconv = hush diff-driver"));
    return;
  }

  const file = a._[0];
  if (!file) die("Usage: hush diff-driver --install   or   hush diff-driver <vault.json>");
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (e) {
    die(`Could not read ${file}: ${(e as Error).message}`);
  }
  process.stdout.write(formatVaultForDiff(raw));
}

export async function cmdDiff(a: Args): Promise<void> {
  const ref = a._[0] ?? "HEAD";
  const loc = resolveVaultPath(process.cwd());
  if (!loc || !existsSync(loc.vaultPath)) die("No vault in this repository.");
  const root = loc.hushDir.replace(/[/\\]\.hush$/, "");
  let beforeRaw: string;
  try {
    beforeRaw = execFileSync("git", ["show", `${ref}:.hush/vault.json`], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    die(`Could not read .hush/vault.json at git ref "${ref}".`);
  }
  const before = parseJson(beforeRaw) as VaultFile;
  const after = parseJson(readFileSync(loc.vaultPath, "utf8")) as VaultFile;
  const d = diffVaultFiles(before, after);

  if (bool(a, "json")) return out(JSON.stringify(d, null, 2));

  const empty =
    !d.schemeChanged &&
    !d.dekChanged &&
    !d.membersAdded.length &&
    !d.membersRemoved.length &&
    !d.keysAdded.length &&
    !d.keysRemoved.length &&
    !d.keysUpdated.length &&
    !d.rulesChanged.length;
  if (empty) return info(dim(`No structural vault changes relative to ${ref}.`));

  info(bold(`Vault changes relative to ${ref}`));
  if (d.schemeChanged) info(`  ${cyan("scheme")}    ${d.schemeChanged.from} → ${d.schemeChanged.to}`);
  if (d.dekChanged) info(`  ${cyan("dek gen")}   ${d.dekChanged.from} → ${d.dekChanged.to}`);
  for (const m of d.membersAdded) info(`  ${green("+ member")}  ${m}`);
  for (const m of d.membersRemoved) info(`  ${red("- member")}  ${m}`);
  for (const k of d.keysAdded) info(`  ${green("+ key")}     ${k}`);
  for (const k of d.keysRemoved) info(`  ${red("- key")}     ${k}`);
  for (const k of d.keysUpdated) info(`  ${yellow("~ key")}     ${k}`);
  for (const r of d.rulesChanged) info(`  ${cyan("~ rule")}    ${r}`);
}
