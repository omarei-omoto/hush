/**
 * `hush status` — concise unified posture, post-quantum encryption, approver,
 * and setup overview. Never decrypts secret values.
 */
import { existsSync } from "node:fs";
import { Vault, resolveVaultPath } from "../vault.ts";
import { SCHEME_V4 } from "../crypto.ts";
import { loadIdentity, loadPqIdentity } from "../identity.ts";
import { assess } from "../posture.ts";
import { loadPeers } from "../relay.ts";
import { loadWebAuthnDevices } from "../webauthn.ts";
import { doctorReport } from "./doctor.ts";
import { type Args, bool } from "../cli/args.ts";
import { bold, cyan, dim, green, info, out, yellow } from "../cli/output.ts";

export async function cmdStatus(a: Args): Promise<void> {
  const loc = resolveVaultPath(process.cwd());
  const vault = loc && existsSync(loc.vaultPath) ? Vault.open(loc.vaultPath) : null;
  const root = loc ? loc.hushDir.replace(/[/\\]\.hush$/, "") : null;
  const posture = assess(vault, loc?.hushDir ?? null, root);
  const id = loadIdentity();
  const pq = loadPqIdentity();
  const passkeys = loadWebAuthnDevices();
  const peers = loadPeers();
  const doctor = doctorReport();

  const payload = {
    project: root,
    vault: vault
      ? {
          name: vault.data.name,
          scheme: vault.data.scheme,
          postQuantum: vault.data.scheme === SCHEME_V4,
          generation: vault.data.dek.generation,
          sets: vault.sets().length,
          recipients: Object.keys(vault.data.recipients).length,
        }
      : null,
    identity: {
      source: id?.source ?? null,
      postQuantumReady: Boolean(pq || id?.pq),
    },
    posture: {
      rung: posture.rung,
      max: 5,
      title: posture.name,
      next: posture.next?.label ?? null,
    },
    approvers: {
      passkeys: passkeys.map((d) => ({ name: d.name, rpId: d.rpId })),
      relayPeers: peers.map((p) => ({ name: p.name, kind: p.kind })),
    },
    doctor: {
      ok: doctor.checks.every((c) => c.ok),
      failing: doctor.checks.filter((c) => !c.ok).length,
      total: doctor.checks.length,
    },
  };

  if (bool(a, "json")) return out(JSON.stringify(payload, null, 2));

  info(bold("hush status"));
  info("");
  info(`  ${bold("Posture:")}    rung ${posture.rung}/5 — ${posture.name}`);
  if (posture.next) info(`  ${bold("Next rung:")}  ${cyan(posture.next.label)}  ${dim("(hush secure)")}`);
  if (vault) {
    const pqBadge = vault.data.scheme === SCHEME_V4
      ? green("hush/v4 (post-quantum X-Wing)")
      : yellow(`${vault.data.scheme} (upgrade: hush secure --pq)`);
    info(`  ${bold("Vault:")}      ${vault.data.name}  ${pqBadge}  ${dim(`gen ${vault.data.dek.generation}, ${vault.sets().length} set(s), ${Object.keys(vault.data.recipients).length} recipient(s)`)}`);
  } else {
    info(`  ${bold("Vault:")}      ${dim("none in this directory (hush init or hush start)")}`);
  }
  info(`  ${bold("Identity:")}   ${id ? id.source : yellow("none (hush id --create)")}${pq || id?.pq ? green(" + PQ X-Wing") : ""}`);
  const approverBits = [
    ...(passkeys.length ? [`${passkeys.length} WebAuthn passkey${passkeys.length === 1 ? "" : "s"}`] : []),
    ...(peers.length ? [`${peers.length} relay peer${peers.length === 1 ? "" : "s"}`] : []),
  ];
  info(`  ${bold("Approvers:")}  ${approverBits.length ? approverBits.join(", ") : dim("local only (pair phone: hush approvals pair --phone)")}`);
  const failCount = payload.doctor.failing;
  info(
    `  ${bold("Doctor:")}     ${failCount ? yellow(`${failCount} issue${failCount === 1 ? "" : "s"} — run \`hush doctor\``) : green("healthy")}`,
  );
}
