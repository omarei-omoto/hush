/**
 * `hush devices` — global trusted devices mesh: pair computers or phones,
 * sync your encrypted global library across machines, and bio-auth on one
 * device to unlock the rest on the same LAN or Tailnet.
 */
import { readFileSync, statSync } from "node:fs";
import { requestApproval } from "../approval.ts";
import { biometryStatus } from "../biometry.ts";
import { installDevicesDaemon, uninstallDevicesDaemon } from "../daemon.ts";
import {
  DEFAULT_UNLOCK_TTL_SECONDS,
  DeviceMeshServer,
  MAX_UNLOCK_TTL_SECONDS,
  devicesOverview,
  joinDeviceMesh,
  lockMeshDevices,
  probeLocalMeshControl,
  requestLocalControlPairing,
  revokeDevice,
  setMeshNotifyUrl,
  setMeshTailnetOnly,
  setMeshTunnelUrl,
  setRequireRemoteUnlock,
  stopLocalControlPairing,
  syncWithDevices,
  unlockMeshDevices,
  waitForLocalMeshControl,
  waitLocalControlJoin,
  waitLocalControlPhone,
  type LocalMeshControlStatus,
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

function parseOptionalPort(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port must be a valid port number (0–65535).");
  return port;
}

function canAutoInstallDaemon(a: Args): boolean {
  if (process.platform !== "darwin" && process.platform !== "linux") return false;
  if (bool(a, "no-daemon") || process.env.HUSH_NO_DAEMON === "1") return false;
  if (process.env.HUSH_HOME) return false;
  return true;
}

function fileSizeOrZero(path: string): number {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

function readLogTail(path: string, fromByteOffset = 0, maxLines = 12): string {
  try {
    const buf = readFileSync(path);
    if (buf.length <= fromByteOffset) return "";
    return buf.subarray(fromByteOffset).toString("utf8").trim().split("\n").slice(-maxLines).join("\n");
  } catch {
    return "";
  }
}

async function ensureBackgroundMesh(
  a: Args,
  opts: { allowLan?: boolean; tailnetOnly?: boolean; tunnelUrl?: string; name?: string; noTls?: boolean } = {},
): Promise<LocalMeshControlStatus | null> {
  const existing = await probeLocalMeshControl(800);
  if (existing) return existing;
  if (!canAutoInstallDaemon(a)) return null;

  const args: string[] = [];
  if (opts.name) args.push("--name", opts.name);
  if (opts.noTls) args.push("--no-tls");
  if (opts.allowLan) args.push("--allow-lan");
  if (opts.tailnetOnly) args.push("--tailnet-only");
  if (opts.tunnelUrl) args.push("--tunnel", opts.tunnelUrl);

  try {
    const pre = installDevicesDaemon(args, { dryRun: true });
    const errOffset = fileSizeOrZero(pre.errPath);
    const installed = installDevicesDaemon(args);
    const live = await waitForLocalMeshControl(12_000);
    if (live) {
      const urls = live.meshUrls?.length ? live.meshUrls.join(", ") : live.meshUrl;
      info(`${green("✓")} background mesh running on ${cyan(urls)}`);
      return live;
    }
    const tail = readLogTail(installed.errPath, errOffset);
    if (tail) {
      info(yellow(`  Note: background service did not answer yet (${installed.errPath}):`));
      info(dim(`  ${tail.split("\n").join("\n  ")}`));
    }
  } catch { /* fall back gracefully */ }
  return null;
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

function viaLabel(via?: string): string {
  if (via === "tailnet") return "Tailnet";
  if (via === "lan") return "LAN";
  if (via === "overlay") return "Overlay";
  if (via === "tunnel") return "Tunnel";
  return "";
}

async function lsDevices(a: Args): Promise<void> {
  const view = await devicesOverview();
  if (bool(a, "json")) {
    out(JSON.stringify(view, null, 2));
    return;
  }

  info(bold(`This device: ${shown(view.self.name)}`));
  const netParts: string[] = [];
  if (view.self.tailnetDns) netParts.push(`Tailnet: ${view.self.tailnetDns}${view.self.tailnetIp ? ` (${view.self.tailnetIp})` : ""}`);
  if (view.self.lanIps.length) netParts.push(`LAN/overlay: ${view.self.lanIps.join(", ")}`);
  if (view.self.tunnelUrl) netParts.push(`Tunnel: ${view.self.tunnelUrl}`);
  const netLine = netParts.length ? netParts.join(" · ") : "Local only (no LAN or Tailnet interface detected)";
  info(`  ${dim(netLine)}`);
  const keySummary =
    view.self.vault.keyCount > 0
      ? `${view.self.vault.keyCount} key${view.self.vault.keyCount === 1 ? "" : "s"} across ${view.self.vault.setCount} set${view.self.vault.setCount === 1 ? "" : "s"}`
      : "empty";
  info(`  ${dim(`Global library: ${keySummary}`)}`);
  if (view.self.serving && view.self.meshUrl) {
    const endpoints = view.self.meshUrls.length ? view.self.meshUrls.join(" · ") : view.self.meshUrl;
    info(`  ${green("● Serving")} ${dim(endpoints)}`);
  } else {
    info(`  ${yellow("○ Background service not running")} ${dim("— run")} ${cyan("hush devices serve --install")}`);
  }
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
      const live = d.live;
      const via = viaLabel(live?.via);
      if (live?.state === "synced") {
        const keys = live.remoteKeyCount !== undefined ? `${live.remoteKeyCount} key${live.remoteKeyCount === 1 ? "" : "s"}` : "";
        const meta = [keys, via ? `via ${via}` : "", live.latencyMs ? `${live.latencyMs}ms` : ""].filter(Boolean).join(" · ");
        info(`  ${green("●")} ${bold(shown(d.name))}  ${green("In sync")}  ${dim(meta || d.url)}`);
      } else if (live?.state === "out-of-sync") {
        const meta = [live.reason ?? "", via ? `via ${via}` : ""].filter(Boolean).join(" · ");
        info(`  ${yellow("◐")} ${bold(shown(d.name))}  ${yellow("Out of sync")}  ${dim(meta)}`);
        if (live.nextStep) info(`      ${dim("→")} ${cyan(live.nextStep)}`);
      } else if (live?.state === "needs-url") {
        info(`  ${yellow("○")} ${bold(shown(d.name))}  ${yellow("Needs connection")}  ${dim("(no address recorded yet)")}`);
        if (live.nextStep) info(`      ${dim("→")} ${cyan(live.nextStep)}`);
      } else if (live?.state === "offline") {
        info(`  ${dim("○")} ${bold(shown(d.name))}  ${yellow("Offline")}  ${dim(live.reason ?? d.url ?? "")}`);
        if (live.nextStep) info(`      ${dim("→")} ${dim(live.nextStep)}`);
      } else {
        const synced = d.lastSync ? `synced ${d.lastSync.slice(0, 16).replace("T", " ")}` : "not synced yet";
        info(`  ${bold(shown(d.name))}  ${dim(d.scope)}  ${dim(d.url || "(client)")}  ${dim(synced)}`);
      }
    }
  } else {
    info(dim("No other computers paired yet. Run  hush devices pair  or open  hush ui → Devices."));
  }

  if (view.passkeys.length) {
    info("");
    info(bold("Paired phones & passkeys"));
    for (const p of view.passkeys) {
      const kindTag = p.kind === "native-android" ? "Android app" : p.kind === "native-ios" ? "iOS app" : "Passkey";
      info(`  ${bold(shown(p.name))}  ${green(kindTag)}  ${dim(p.origin)}  ${dim(`paired ${p.pairedAt.slice(0, 10)}`)}`);
    }
  }

  info("");
  if (view.guidance.length) {
    info(bold("What to do next"));
    for (const tip of view.guidance) info(`  ${cyan("→")} ${tip}`);
  } else if (view.computers.length) {
    info(`${green("✓")} All trusted devices are online and in sync.`);
  }
}

async function pairDevice(a: Args): Promise<void> {
  requireIdentity();
  const port = parseOptionalPort(str(a, "port"));
  const host = str(a, "host");
  const name = str(a, "name");
  const noTls = bool(a, "no-tls");
  const allowLan = bool(a, "allow-lan");
  const tailnetOnly = bool(a, "tailnet-only");
  const tunnelUrl = str(a, "tunnel");
  const phoneOnly = bool(a, "phone");

  // Prefer the persistent background mesh daemon (auto-installing it if needed)
  // so pairing never collides with another app's port or requires `--port` / `--uninstall`.
  if (port === undefined && !host && !tunnelUrl && !tailnetOnly) {
    const daemon = await ensureBackgroundMesh(a, { allowLan, name, noTls });
    if (daemon) {
      const session = await requestLocalControlPairing(300_000);
      if (session) {
        const ac = new AbortController();
        const onSig = () => {
          ac.abort();
          void stopLocalControlPairing();
        };
        process.once("SIGINT", onSig);
        process.once("SIGTERM", onSig);
        try {
          if (phoneOnly) {
            info(bold("Pair a phone (Hush Android app or browser passkey)"));
            info("");
            if (session.phoneNeedsHttps) {
              info(yellow("  Note: Tailscale HTTPS certificate is not active on this machine."));
              info(dim("  Scan with the Hush Android app over Wi-Fi LAN, or enable Tailscale HTTPS for browser passkeys."));
              info("");
            }
            if (!bool(a, "no-qr")) {
              info(qrToTerminal(session.phoneUrl, "M", 2, bool(a, "qr-invert") || qrShouldInvert()));
              info("");
            }
            info(`  ${cyan(session.phoneUrl)}`);
            info(dim("\n  Scan with the Hush Android app (instant fingerprint popup on Wi-Fi or Tailscale) or open in a browser."));
            info(dim("  Waiting for biometric registration (expires in 5m; Ctrl-C to cancel)…\n"));

            const device = await waitLocalControlPhone(session.phoneToken, ac.signal);
            if (!device) die("Pairing cancelled or timed out.");
            const kindLabel = device.kind === "native-android" ? "Android app" : device.kind === "native-ios" ? "iOS app" : "passkey";
            info(`${green("✓")} paired ${kindLabel} ${bold(shown(device.name))} (${device.rpId})`);
            return;
          }

          info(bold("Add another computer to your trusted devices"));
          info("");
          info(`  Run this on your other computer (or paste the code into ${cyan("hush ui → Devices → Join")}):`);
          info("");
          info(`    ${cyan(session.computerCommand)}`);
          info("");
          info(dim(`  Listening on ${daemon.meshUrl} (${daemon.scope}${daemon.tlsActive ? ", HTTPS" : ", LAN HMAC+Ed25519"})`));
          info(dim("  Waiting for the other computer to join (expires in 5m; Ctrl-C to cancel)…\n"));

          const devName = await waitLocalControlJoin(300_000, ac.signal);
          if (!devName) die("Pairing cancelled or timed out.");
          info(`${green("✓")} ${bold(shown(devName))} joined your trusted devices and synced your global library.`);
          return;
        } finally {
          process.removeListener("SIGINT", onSig);
          process.removeListener("SIGTERM", onSig);
        }
      }
    }
  }

  let joinedResolve: ((name: string) => void) | null = null;
  const joinedPromise = new Promise<string>((resolve) => {
    joinedResolve = resolve;
  });

  const server = new DeviceMeshServer({
    ...(port !== undefined ? { port } : {}),
    ...(host ? { host } : {}),
    ...(name ? { name } : {}),
    noTls,
    allowLan,
    ...(tailnetOnly ? { tailnetOnly: true } : {}),
    ...(tunnelUrl ? { tunnelUrl } : {}),
    onEvent: (ev) => {
      if (ev.kind === "joined" && ev.device) joinedResolve?.(ev.device);
    },
  });

  try {
    await server.listen();
    const session = server.startPairing({ ttlMs: 300_000 });

    if (phoneOnly) {
      info(bold("Pair a phone (Hush Android app or browser passkey)"));
      info("");
      if (session.phoneNeedsHttps) {
        info(yellow("  Note: Tailscale HTTPS certificate is not active on this machine."));
        info(dim("  Scan with the Hush Android app over Wi-Fi LAN, or enable Tailscale HTTPS for browser passkeys."));
        info("");
      }
      if (!bool(a, "no-qr")) {
        info(qrToTerminal(session.phoneUrl, "M", 2, bool(a, "qr-invert") || qrShouldInvert()));
        info("");
      }
      info(`  ${cyan(session.phoneUrl)}`);
      info(dim("\n  Scan with the Hush Android app (instant fingerprint popup on Wi-Fi or Tailscale) or open in a browser."));
      info(dim("  Waiting for biometric registration (expires in 5m; Ctrl-C to cancel)…\n"));

      const ac = new AbortController();
      const onSig = () => ac.abort();
      process.once("SIGINT", onSig);
      process.once("SIGTERM", onSig);
      try {
        const device = await server.hub.waitForPairing(session.phoneToken, ac.signal);
        if (!device) die("Pairing cancelled or timed out.");
        const kindLabel = device.kind === "native-android" ? "Android app" : device.kind === "native-ios" ? "iOS app" : "passkey";
        info(`${green("✓")} paired ${kindLabel} ${bold(shown(device.name))} (${device.rpId})`);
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
  const allowLan = bool(a, "allow-lan");
  const tailnetOnly = bool(a, "tailnet-only");
  const tunnelUrl = str(a, "tunnel");

  // Ensure this machine's own mesh service is up first so the host immediately
  // receives all our live endpoints (Tailnet + LAN + overlays) and two-way sync/unlock work out of the box.
  const localDaemon = await ensureBackgroundMesh(a, { allowLan, tailnetOnly, tunnelUrl, name });

  info(dim("Connecting to host — approve the prompt on your other computer…"));
  const res = await joinDeviceMesh(code, {
    ...(name ? { name } : {}),
    ...(localDaemon?.meshUrl ? { localUrl: localDaemon.meshUrl } : {}),
    ...(localDaemon?.meshUrls?.length ? { localUrls: localDaemon.meshUrls } : {}),
  });
  info(`${green("✓")} joined ${bold(shown(res.hostName))} (${res.scope}) · safety code ${bold(res.safetyCode)}`);
  info(`  ${dim(`Global library synced (${res.addedKeys} key${res.addedKeys === 1 ? "" : "s"} added).`)}`);
  if (res.backupPath) info(`  ${dim(`Previous local library backed up to ${res.backupPath}`)}`);
  if (res.unlocked) info(`  ${green("● Unlocked")} via ${bold(shown(res.hostName))}`);
}

async function syncDevices(a: Args): Promise<void> {
  requireIdentity();
  const target = a._[1];
  const res = await syncWithDevices({ ...(target ? { device: target } : {}) });
  if (!res.details.length) {
    info(
      target
        ? yellow(`No trusted computer named "${target}". Run \`hush devices\` to see paired computers.`)
        : dim("No trusted computers paired yet. Run `hush devices pair` on one computer and `hush devices join` on the other."),
    );
    return;
  }
  for (const d of res.details) {
    const via = viaLabel(d.via);
    if (d.status === "up-to-date") {
      const meta = [d.totalKeys !== undefined ? `${d.totalKeys} key${d.totalKeys === 1 ? "" : "s"}` : "", via ? `via ${via}` : ""]
        .filter(Boolean)
        .join(" · ");
      info(`${green("✓")} ${bold(shown(d.device))} is already up to date${meta ? ` ${dim(`(${meta})`)}` : ""}`);
    } else if (d.status === "synced") {
      const changes: string[] = [];
      if (d.addedKeys) changes.push(`+${d.addedKeys} pulled`);
      if (d.updatedKeys) changes.push(`${d.updatedKeys} updated`);
      if (d.remoteAddedKeys) changes.push(`+${d.remoteAddedKeys} pushed`);
      if (d.remoteUpdatedKeys) changes.push(`${d.remoteUpdatedKeys} updated on peer`);
      const meta = [via ? `via ${via}` : "", changes.join(", "), d.totalKeys !== undefined ? `${d.totalKeys} total` : ""]
        .filter(Boolean)
        .join(" · ");
      info(`${green("✓")} synced with ${bold(shown(d.device))}${meta ? ` ${dim(`(${meta})`)}` : ""}`);
    } else if (d.status === "needs-url") {
      info(`${yellow("○")} ${bold(shown(d.device))}: no address recorded yet`);
      if (d.nextStep) info(`  ${cyan("→")} ${d.nextStep}`);
    } else {
      info(`${yellow("!")} ${bold(shown(d.device))}: ${d.error ?? "unreachable"}`);
      if (d.nextStep) info(`  ${cyan("→")} ${d.nextStep}`);
    }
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
  const port = parseOptionalPort(str(a, "port"));
  const host = str(a, "host");
  const name = str(a, "name");
  const noTls = bool(a, "no-tls");
  const allowLan = bool(a, "allow-lan");
  const tailnetOnly = bool(a, "tailnet-only");
  const tunnelUrl = str(a, "tunnel");

  if (bool(a, "install")) {
    const args: string[] = [];
    if (port !== undefined) args.push("--port", String(port));
    if (host) args.push("--host", host);
    if (name) args.push("--name", name);
    if (noTls) args.push("--no-tls");
    if (allowLan) args.push("--allow-lan");
    if (tailnetOnly) args.push("--tailnet-only");
    if (tunnelUrl) args.push("--tunnel", tunnelUrl);
    const pre = installDevicesDaemon(args, { dryRun: true });
    const errOffset = fileSizeOrZero(pre.errPath);
    const res = installDevicesDaemon(args);
    const live = await waitForLocalMeshControl(12_000);
    if (!live) {
      const tail = readLogTail(res.errPath, errOffset);
      if (tail) {
        die(`Background service was installed (${res.unitPath}), but did not start cleanly.\n\n${tail}`);
      }
      info(`${yellow("○")} background service installed (${res.manager}), still starting up — run ${cyan("hush devices")} in a few seconds to confirm.`);
      info(`  ${dim(res.unitPath)}`);
      info(`  ${dim(`Logs: ${res.logPath}`)}`);
      return;
    }
    const endpoints = live.meshUrls?.length ? live.meshUrls.join(" · ") : live.meshUrl;
    info(`${green("✓")} background service running on ${cyan(endpoints)} (${res.manager})`);
    info(`  ${dim(res.unitPath)}`);
    info(`  ${dim(`Logs: ${res.logPath}`)}`);
    return;
  }

  requireIdentity();
  const server = new DeviceMeshServer({
    ...(port !== undefined ? { port } : {}),
    ...(host ? { host } : {}),
    ...(name ? { name } : {}),
    noTls,
    allowLan,
    ...(tailnetOnly ? { tailnetOnly: true } : {}),
    ...(tunnelUrl ? { tunnelUrl } : {}),
    enableControl: true,
    onEvent: (ev) => info(`${dim(new Date().toISOString().slice(11, 19))}  ${ev.kind}${ev.device ? ` (${ev.device})` : ""}: ${ev.detail}`),
  });
  await server.listen();
  const bridge = await startLocalWebAuthnBridge(server.hub);
  info(`${green("✓")} trusted devices mesh listening on ${cyan(server.urls.join(" · "))} (${server.scope}${server.tlsActive ? ", HTTPS" : ""})`);
  if (server.lanUrl && server.lanUrl !== server.url) {
    info(dim(`  Local HTTP endpoint (LAN / ZeroTier / WireGuard / cloudflared): ${server.lanUrl}`));
  }
  info(dim("  Handling encrypted library sync, cross-device biometric unlock, and WebAuthn /approve passkeys. Ctrl-C to stop."));

  // Announce our live URLs to paired peers and pull any changes made while we were asleep/offline.
  void server.announceToPeers().then(async (res) => {
    if (res.announced.length) {
      info(dim(`  Announced live URL to: ${res.announced.join(", ")}`));
      const synced = await syncWithDevices({ timeoutMs: 3000 }).catch(() => null);
      if (synced?.synced.length) {
        const diff = synced.addedKeys || synced.updatedKeys ? ` (+${synced.addedKeys} added, ${synced.updatedKeys} updated)` : " (up to date)";
        info(dim(`  Auto-synced with ${synced.synced.join(", ")}${diff}`));
      }
    }
  });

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
  const tunnelRaw = str(a, "tunnel");
  const tailnetOnlyRaw = str(a, "tailnet-only");
  if (remoteRaw === undefined && notifyRaw === undefined && tunnelRaw === undefined && tailnetOnlyRaw === undefined) {
    const view = await devicesOverview();
    info(`  requireRemoteUnlock: ${bold(view.self.requireRemoteUnlock ? "on" : "off")}`);
    info(`  tailnetOnly:         ${bold(view.self.tailnetOnly ? "on" : "off")}`);
    info(`  tunnelUrl:           ${dim(view.self.tunnelUrl ?? "(none)")}`);
    info(`  notifyUrl:           ${dim(view.self.notifyUrl ?? "(none)")}`);
    return;
  }
  if (remoteRaw !== undefined) {
    if (remoteRaw !== "on" && remoteRaw !== "off") die("--remote-unlock takes on or off.");
    setRequireRemoteUnlock(remoteRaw === "on");
    info(`${green("✓")} requireRemoteUnlock is now ${bold(remoteRaw)}`);
  }
  if (tailnetOnlyRaw !== undefined) {
    if (tailnetOnlyRaw !== "on" && tailnetOnlyRaw !== "off") die("--tailnet-only takes on or off.");
    setMeshTailnetOnly(tailnetOnlyRaw === "on");
    info(`${green("✓")} tailnetOnly is now ${bold(tailnetOnlyRaw)} (restart background service with \`hush devices serve --install\` to apply)`);
  }
  if (tunnelRaw !== undefined) {
    const saved = setMeshTunnelUrl(tunnelRaw === "off" || tunnelRaw === "none" ? null : tunnelRaw);
    info(saved ? `${green("✓")} custom HTTPS tunnel saved (${saved})` : `${green("✓")} custom HTTPS tunnel cleared`);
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
