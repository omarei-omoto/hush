/**
 * `hush devices` — global trusted devices mesh: pair computers or phones,
 * sync your encrypted global library across machines, and bio-auth on one
 * device to unlock the rest on the same LAN or Tailnet.
 */
import { requestApproval } from "../approval.ts";
import { biometryStatus } from "../biometry.ts";
import { installDevicesDaemon, uninstallDevicesDaemon } from "../daemon.ts";
import {
  DEFAULT_MESH_PORT,
  DEFAULT_UNLOCK_TTL_SECONDS,
  DeviceMeshServer,
  MAX_UNLOCK_TTL_SECONDS,
  devicesOverview,
  joinDeviceMesh,
  lockMeshDevices,
  revokeDevice,
  setMeshNotifyUrl,
  setRequireRemoteUnlock,
  syncWithDevices,
  unlockMeshDevices,
} from "../devices.ts";
import { hushHome, requireIdentity } from "../identity.ts";
import { qrShouldInvert, qrToTerminal } from "../qr.ts";
import { startLocalWebAuthnBridge } from "../approvals-web.ts";
import { type Args, bool, str } from "../cli/args.ts";
import { bold, cyan, die, dim, green, info, out, shown, yellow } from "../cli/output.ts";

function parseTtlSeconds(raw: string | undefined): number {
  if (!raw) return DEFAULT_UNLOCK_TTL_SECONDS;
  const trimmed = raw.trim().toLowerCase();
  const m = /^(\d+)(s|m|h)?$/.exec(trimmed);
  if (!m) die(`Invalid duration "${raw}" — try 15m, 30m, or 1h.`);
  const n = Number(m[1]);
  const unit = m[2] ?? "m";
  const secs = unit === "h" ? n * 3600 : unit === "s" ? n : n * 60;
  if (secs < 60 || secs > MAX_UNLOCK_TTL_SECONDS) {
    die(`Unlock window must be between 1m and ${MAX_UNLOCK_TTL_SECONDS / 60}m.`);
  }
  return secs;
}

function parsePort(raw: string | undefined): number {
  const port = Number(raw ?? DEFAULT_MESH_PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port must be a valid port number (0–65535).");
  return port;
}

export async function cmdDevices(a: Args): Promise<void> {
  const sub = a._[0];
  if (!sub || sub === "ls" || sub === "list" || sub === "status") return lsDevices(a);
  if (sub === "pair" || sub === "add") return pairDevice(a);
  if (sub === "join") return joinDevice(a);
  if (sub === "sync") return syncDevices(a);
  if (sub === "unlock") return unlockDevices(a);
  if (sub === "lock") return lockDevices();
  if (sub === "serve") return serveDevices(a);
  if (sub === "policy") return policyDevices(a);
  if (sub === "rm" || sub === "remove" || sub === "revoke") return rmDevice(a);
  die(`Unknown: hush devices ${sub}`, "hush devices [ls|pair|join|sync|unlock|lock|serve|policy|rm]");
}

async function lsDevices(a: Args): Promise<void> {
  const view = await devicesOverview();
  if (bool(a, "json")) {
    out(JSON.stringify(view, null, 2));
    return;
  }

  info(bold(`This device: ${shown(view.self.name)}`));
  const netLine = view.self.tailnetDns
    ? `Tailnet: ${view.self.tailnetDns}${view.self.tailnetIp ? ` (${view.self.tailnetIp})` : ""}`
    : view.self.lanIp
      ? `LAN: ${view.self.lanIp}`
      : "Local only (no LAN or Tailnet interface detected)";
  info(`  ${dim(netLine)}`);
  if (view.unlock) {
    const mins = Math.max(1, Math.ceil(view.unlock.remainingMs / 60_000));
    info(`  ${green("● Unlocked")} via ${bold(shown(view.unlock.by))} (${view.unlock.via}, ${mins}m left · ${view.unlock.scope})`);
  } else {
    info(`  ${dim("○ Locked — run")} ${cyan("hush devices unlock")} ${dim("or unlock in")} ${cyan("hush ui")}`);
  }

  info("");
  if (view.computers.length) {
    info(bold("Trusted computers"));
    for (const d of view.computers) {
      const synced = d.lastSync ? `synced ${d.lastSync.slice(0, 16).replace("T", " ")}` : "not synced yet";
      info(`  ${bold(shown(d.name))}  ${dim(d.scope)}  ${dim(d.url || "(client)")}  ${dim(synced)}`);
    }
  } else {
    info(dim("No other computers paired yet. Run  hush devices pair  or open  hush ui → Devices."));
  }

  if (view.passkeys.length) {
    info("");
    info(bold("Paired phones & passkeys"));
    for (const p of view.passkeys) {
      info(`  ${bold(shown(p.name))}  ${dim(p.origin)}  ${dim(`paired ${p.pairedAt.slice(0, 10)}`)}`);
    }
  }
}

async function pairDevice(a: Args): Promise<void> {
  requireIdentity();
  const port = parsePort(str(a, "port"));
  const host = str(a, "host");
  const name = str(a, "name");
  const noTls = bool(a, "no-tls");
  const allowLan = bool(a, "allow-lan");
  const phoneOnly = bool(a, "phone");

  let joinedResolve: ((name: string) => void) | null = null;
  const joinedPromise = new Promise<string>((resolve) => {
    joinedResolve = resolve;
  });

  const server = new DeviceMeshServer({
    port,
    ...(host ? { host } : {}),
    ...(name ? { name } : {}),
    noTls,
    allowLan,
    onEvent: (ev) => {
      if (ev.kind === "joined" && ev.device) joinedResolve?.(ev.device);
    },
  });

  try {
    await server.listen();
    const session = server.startPairing({ ttlMs: 300_000 });

    if (phoneOnly) {
      info(bold("Pair a phone or browser passkey (Face ID / Android Fingerprint / Touch ID)"));
      info("");
      if (session.phoneNeedsHttps) {
        info(yellow("  Note: Tailscale HTTPS certificate is not active on this machine."));
        info(dim("  Browsers require HTTPS for phone passkeys. Enable HTTPS in Tailscale DNS settings,"));
        info(dim("  or open the localhost URL below in Safari/Chrome on this same Mac."));
        info("");
      }
      if (!bool(a, "no-qr")) {
        info(qrToTerminal(session.phoneUrl, "M", 2, bool(a, "qr-invert") || qrShouldInvert()));
        info("");
      }
      info(`  ${cyan(session.phoneUrl)}`);
      info(dim("\n  Waiting for biometric registration (expires in 5m; Ctrl-C to cancel)…\n"));

      const ac = new AbortController();
      const onSig = () => ac.abort();
      process.once("SIGINT", onSig);
      process.once("SIGTERM", onSig);
      try {
        const device = await server.hub.waitForPairing(session.phoneToken, ac.signal);
        if (!device) die("Pairing cancelled or timed out.");
        info(`${green("✓")} paired passkey ${bold(shown(device.name))} (${device.rpId})`);
      } finally {
        process.removeListener("SIGINT", onSig);
        process.removeListener("SIGTERM", onSig);
      }
      return;
    }

    info(bold("Add another computer to your trusted devices"));
    info("");
    info(`  Run this on your other computer (or paste the code into ${cyan("hush ui → Devices → Join")}):`);
    info("");
    info(`    ${cyan(session.computerCommand)}`);
    info("");
    info(dim(`  Listening on ${server.url} (${server.scope}${server.tlsActive ? ", HTTPS" : ", LAN HMAC+Ed25519"})`));
    info(dim("  Waiting for the other computer to join (expires in 5m; Ctrl-C to cancel)…\n"));

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Pairing timed out after 5 minutes.")), 300_000);
      timer.unref?.();
      const onSig = () => {
        clearTimeout(timer);
        reject(new Error("Pairing cancelled."));
      };
      process.once("SIGINT", onSig);
      process.once("SIGTERM", onSig);
      joinedPromise.then((devName) => {
        clearTimeout(timer);
        process.removeListener("SIGINT", onSig);
        process.removeListener("SIGTERM", onSig);
        info(`${green("✓")} ${bold(shown(devName))} joined your trusted devices and synced your global library.`);
        info(dim("  Run `hush devices serve --install` to keep syncing & cross-device unlock running in the background."));
        resolve();
      });
    });
  } finally {
    await server.close();
  }
}

async function joinDevice(a: Args): Promise<void> {
  const code = a._[1];
  if (!code) die("Usage: hush devices join <hushdev1:...>", "Get the code from `hush devices pair` or `hush ui → Devices`.");
  requireIdentity();
  const name = str(a, "name");
  info(dim("Connecting to host — approve the prompt on your other computer…"));
  const res = await joinDeviceMesh(code, { ...(name ? { name } : {}) });
  info(`${green("✓")} joined ${bold(shown(res.hostName))} (${res.scope}) · safety code ${bold(res.safetyCode)}`);
  info(`  ${dim(`Global library synced (${res.addedKeys} key${res.addedKeys === 1 ? "" : "s"} added).`)}`);
  if (res.backupPath) info(`  ${dim(`Previous local library backed up to ${res.backupPath}`)}`);
  if (res.unlocked) info(`  ${green("● Unlocked")} via ${bold(shown(res.hostName))}`);
}

async function syncDevices(a: Args): Promise<void> {
  requireIdentity();
  const target = a._[1];
  const res = await syncWithDevices({ ...(target ? { device: target } : {}) });
  if (!res.synced.length && !res.errors.length) {
    info(dim("No reachable trusted computers with a sync URL. Start `hush devices serve` or `hush ui` on your other machine."));
    return;
  }
  for (const name of res.synced) {
    info(`${green("✓")} synced with ${bold(shown(name))}`);
  }
  if (res.addedKeys || res.updatedKeys) {
    info(`  ${dim(`${res.addedKeys} added, ${res.updatedKeys} updated${res.conflicts ? `, ${res.conflicts} conflict(s)` : ""}.`)}`);
  }
  for (const err of res.errors) {
    info(`${yellow("!")} ${bold(shown(err.device))}: ${err.error}`);
  }
}

async function unlockDevices(a: Args): Promise<void> {
  requireIdentity();
  const ttlSeconds = parseTtlSeconds(str(a, "for"));
  const res = await unlockMeshDevices({ ttlSeconds });
  if (!res.ok) die(res.reason);
  const mins = Math.round(ttlSeconds / 60);
  info(`${green("✓")} unlocked for ${mins}m via ${bold(shown(res.grant.issuedBy))} (${res.grant.via})`);
  if (res.notified.length) {
    info(`  ${dim(`Broadcast to: ${res.notified.join(", ")}`)}`);
  }
  if (res.unreachable.length) {
    info(`  ${dim(`Offline right now (will pick up unlock when they reconnect): ${res.unreachable.join(", ")}`)}`);
  }
}

async function lockDevices(): Promise<void> {
  const res = await lockMeshDevices();
  info(`${green("✓")} locked${res.notified.length ? ` — revoked on ${res.notified.join(", ")}` : ""}`);
}

async function serveDevices(a: Args): Promise<void> {
  if (bool(a, "uninstall")) {
    const res = uninstallDevicesDaemon();
    info(res.removed ? `${green("✓")} removed background service (${res.unitPath})` : dim(`No background service installed at ${res.unitPath}.`));
    return;
  }
  const port = parsePort(str(a, "port"));
  const host = str(a, "host");
  const name = str(a, "name");
  const noTls = bool(a, "no-tls");
  const allowLan = bool(a, "allow-lan");

  if (bool(a, "install")) {
    const args: string[] = ["--port", String(port)];
    if (host) args.push("--host", host);
    if (name) args.push("--name", name);
    if (noTls) args.push("--no-tls");
    if (allowLan) args.push("--allow-lan");
    const res = installDevicesDaemon(args);
    info(`${green("✓")} installed background service (${res.manager})`);
    info(`  ${dim(res.unitPath)}`);
    info(`  ${dim(`Logs: ${res.logPath}`)}`);
    return;
  }

  requireIdentity();
  const server = new DeviceMeshServer({
    port,
    ...(host ? { host } : {}),
    ...(name ? { name } : {}),
    noTls,
    allowLan,
    onEvent: (ev) => info(`${dim(new Date().toISOString().slice(11, 19))}  ${ev.kind}${ev.device ? ` (${ev.device})` : ""}: ${ev.detail}`),
  });
  await server.listen();
  const bridge = await startLocalWebAuthnBridge(server.hub);
  info(`${green("✓")} trusted devices mesh listening on ${cyan(server.url)} (${server.scope}${server.tlsActive ? ", HTTPS" : ""})`);
  info(dim("  Handling encrypted library sync, cross-device biometric unlock, and WebAuthn /approve passkeys. Ctrl-C to stop."));

  await new Promise<void>((resolve) => {
    const stop = async () => {
      await bridge.close();
      await server.close();
      resolve();
    };
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
}

async function policyDevices(a: Args): Promise<void> {
  const remoteRaw = str(a, "remote-unlock");
  const notifyRaw = str(a, "notify-url");
  if (remoteRaw === undefined && notifyRaw === undefined) {
    const view = await devicesOverview();
    info(`  requireRemoteUnlock: ${bold(view.self.requireRemoteUnlock ? "on" : "off")}`);
    info(`  notifyUrl:           ${dim(view.self.notifyUrl ?? "(none)")}`);
    return;
  }
  if (remoteRaw !== undefined) {
    if (remoteRaw !== "on" && remoteRaw !== "off") die("--remote-unlock takes on or off.");
    setRequireRemoteUnlock(remoteRaw === "on");
    info(`${green("✓")} requireRemoteUnlock is now ${bold(remoteRaw)}`);
  }
  if (notifyRaw !== undefined) {
    const saved = setMeshNotifyUrl(notifyRaw === "off" || notifyRaw === "none" ? null : notifyRaw);
    info(saved ? `${green("✓")} push alert URL saved (${saved})` : `${green("✓")} push alert URL cleared`);
  }
}

async function rmDevice(a: Args): Promise<void> {
  const name = a._[1];
  if (!name) die("Usage: hush devices rm <name>", "Run `hush devices` to see paired computers and passkeys.");
  requireIdentity();
  const bio = biometryStatus();
  const ap = await requestApproval(hushHome(), {
    action: "add",
    summary: `Revoke trusted device "${name}" and re-key your global library`,
    detail: [`Device:  ${name}`],
    scope: `mesh:rm:${name}`,
    ttlSeconds: 0,
    biometry: bio.available ? "preferred" : "off",
    sessionGrant: false,
    noCache: true,
  });
  if (ap.decision === "deny" || ap.decision === "timeout") {
    die(ap.note ?? `Not approved (${ap.decision}).`);
  }
  const res = await revokeDevice(name);
  info(
    `${green("✓")} removed ${res.kind} ${bold(shown(res.removed))}` +
      (res.reEncrypted ? ` and re-sealed ${res.reEncrypted} global secret${res.reEncrypted === 1 ? "" : "s"}` : ""),
  );
}
