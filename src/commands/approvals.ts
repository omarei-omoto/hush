/**
 * `hush approvals` and `hush relay` — approvals for a machine nobody is sitting
 * at (F-4). The protocol is relay.ts; the mailbox is relay-server.ts.
 *
 * On the server (the requester):   hush approvals pair --relay https://relay.example
 * On your laptop (the approver):   hush approvals accept hushpair1:…@https://relay.example
 *                                  hush approvals listen
 *
 * From then on, an approval the server cannot put in front of anyone goes to
 * your laptop instead: the usual dialog, or your fingerprint, and the answer
 * goes back signed.
 *
 * No relay to hand? Run one on the laptop and carry it over the SSH session:
 *
 *   hush relay serve                         (laptop, localhost:8787)
 *   ssh -R 8787:localhost:8787 server        then pair with --relay http://localhost:8787
 */
import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { requestApproval } from "../approval.ts";
import { hushHome } from "../identity.ts";
import { encodeSpk } from "../crypto.ts";
import {
  checkRelayUrl, currentTransport, decodePairingCode, defaultDeviceName, encodePairingCode, listenForRequests, loadDevice,
  loadPeers, makeHello, openHello, pairingKeys, pairingSafetyNumber, removePeer, savePeer, type Peer,
} from "../relay.ts";
import { createRelayServer } from "../relay-server.ts";
import { qrShouldInvert, qrToTerminal } from "../qr.ts";
import { tailnetCert, tailnetIPv4, tailnetName, tailnetRelayLines } from "../tailscale.ts";
import {
  checkNotifyUrl, createWebAuthnServer, saveNotifyUrl, setActiveWebAuthnHub, startLocalWebAuthnBridge, WebAuthnHub,
} from "../approvals-web.ts";
import { loadWebAuthnDevices, removeWebAuthnDevice } from "../webauthn.ts";
import { installApprovalsDaemon, uninstallApprovalsDaemon } from "../daemon.ts";
import { type Args, bool, list, str } from "../cli/args.ts";
import { bold, cyan, die, dim, green, info, red, shown, yellow } from "../cli/output.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * What an "Allow for a while" on this device covers: the paired device that
 * asked, and exactly what the person was shown. Not the request's id — that
 * is the requester's to choose, and keying the grant on it let a reused id
 * carry a different action through an earlier allow, with no dialog.
 */
export function relayGrantScope(
  peer: { spk: string },
  r: { action: string; summary: string; detail: string[]; host: string; id?: string },
): string {
  const shownToThePerson = JSON.stringify([r.action, r.summary, r.detail, r.host]);
  return `relay:${peer.spk}:${createHash("sha256").update(shownToThePerson).digest("hex")}`;
}

export async function cmdApprovals(a: Args): Promise<void> {
  const sub = a._[0];
  if (!sub || sub === "ls" || sub === "list") return ls();
  if (sub === "pair") return pair(a);
  if (sub === "accept") return accept(a);
  if (sub === "listen") return listen(a);
  if (sub === "rm" || sub === "remove" || sub === "unpair") {
    const name = a._[1];
    if (!name) die("Which pairing?", "hush approvals ls shows them.");
    const gone = removePeer(name);
    if (gone) {
      return info(`${green("✓")} unpaired ${bold(shown(gone.name))} — it can no longer ${gone.kind === "approver" ? "approve for this machine" : "send requests here"}`);
    }
    const goneWeb = removeWebAuthnDevice(name);
    if (goneWeb) {
      return info(`${green("✓")} unpaired passkey ${bold(shown(goneWeb.name))} (${goneWeb.rpId}) — it can no longer approve for this machine`);
    }
    die(`Nothing paired called "${name}".`, "hush approvals ls shows them.");
  }
  die(`Unknown: hush approvals ${sub}`, "hush approvals pair | accept | listen | ls | rm");
}

function ls(): void {
  const peers = loadPeers();
  const passkeys = loadWebAuthnDevices();
  if (!peers.length && !passkeys.length) {
    info(dim("Nothing paired. Phone / other Mac:  hush approvals pair --phone   or relay:  hush approvals pair --relay <url>"));
    return;
  }
  for (const p of peers) {
    const role = p.kind === "approver"
      ? p.for?.length ? `approves broker requests from ${p.for.join(", ")}` : "approves for this machine"
      : "sends its approvals here";
    info(`  ${bold(shown(p.name))}  ${dim(role)}  ${dim(p.relay)}  ${dim(p.spk.slice(0, 20) + "…")}`);
  }
  for (const d of passkeys) {
    const role = d.for?.length ? `passkey (Face ID / Touch ID / fingerprint) for ${d.for.join(", ")}` : "passkey (Face ID / Touch ID / fingerprint)";
    info(`  ${bold(shown(d.name))}  ${dim(role)}  ${dim(d.origin)}  ${dim(d.id.slice(0, 14) + "…")}`);
  }
}

/** Resolve host, rpId, origin, and optional Tailscale TLS cert for WebAuthn approvals. */
function resolveWebEndpoint(a: Args): { bindHost: string; port: number; rpId: string; origin: string; tls?: { cert: string; key: string } } {
  const port = Number(str(a, "port") ?? 8789);
  if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port is a port number");
  const wantNoTls = bool(a, "no-tls") || bool(a, "local");
  const explicitHost = str(a, "host");
  const dns = !wantNoTls && !explicitHost ? tailnetName() : null;
  const ip = dns ? tailnetIPv4() : null;
  if (dns && ip) {
    const cert = tailnetCert(dns, join(hushHome(), "broker"));
    if (!("error" in cert)) {
      return { bindHost: ip, port, rpId: dns, origin: `https://${dns}:${port}`, tls: cert };
    }
    info(yellow(`  Tailscale HTTPS cert unavailable (${cert.error}) — binding locally on localhost.`));
    info(dim("  Enable HTTPS certificates in Tailscale DNS settings for phone/cross-Mac WebAuthn over your tailnet."));
  }
  const bindHost = explicitHost ?? "127.0.0.1";
  const rpId = bindHost === "127.0.0.1" || bindHost === "::1" ? "localhost" : bindHost;
  return { bindHost, port, rpId, origin: `http://${rpId}:${port}` };
}

/** Pair a phone (iPhone Face ID / Android Fingerprint) or another Mac's Touch ID via WebAuthn. */
async function pairPhone(a: Args): Promise<void> {
  const forLogins = list(a, "for");
  if (forLogins.some((l) => !/^[^\s@]+@[^\s@]+$/.test(l))) die("--for takes tailnet logins, like you@example.com.");
  const notifyArg = str(a, "notify-url");
  if (notifyArg) {
    try {
      saveNotifyUrl(checkNotifyUrl(notifyArg));
    } catch (e) {
      die((e as Error).message);
    }
  }
  const waitSeconds = Math.min(Number(str(a, "timeout") ?? 300) || 300, 1800);
  const ep = resolveWebEndpoint(a);
  const hub = new WebAuthnHub({ rpId: ep.rpId, origin: ep.origin, ...(notifyArg ? { notifyUrl: notifyArg } : {}) });
  const server = createWebAuthnServer(hub, ep.tls);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(ep.port, ep.bindHost, () => resolve());
  });
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : ep.port;
  const origin = `${ep.tls ? "https" : "http"}://${ep.rpId}:${actualPort}`;
  // Re-create hub with actual ephemeral port when --port 0 was passed.
  const activeHub = actualPort === ep.port ? hub : new WebAuthnHub({ rpId: ep.rpId, origin, ...(notifyArg ? { notifyUrl: notifyArg } : {}) });
  if (activeHub !== hub) {
    hub.close();
    server.close();
    die("Pass an explicit --port (default 8789) for phone pairing.");
  }

  const pairing = hub.createPairing({
    defaultName: str(a, "name") ?? "My Phone",
    forLogins,
    ttlMs: waitSeconds * 1000,
  });

  info(bold("Open this link on your iPhone, Android phone, or other Mac to pair with biometrics:"));
  info("");
  info(`  ${cyan(pairing.url)}`);
  if (!bool(a, "no-qr")) {
    const invert = bool(a, "qr-invert") || qrShouldInvert();
    info("");
    info(dim(`  or scan:${invert ? " (inverted for light terminal)" : " (pass --qr-invert on a light terminal)"}`));
    info(qrToTerminal(pairing.url, "M", 2, invert));
  }
  info("");
  if (!ep.tls) {
    info(dim("  Tip: for phones over Tailscale, enable Tailscale HTTPS certs so this serves https://<machine>.ts.net."));
  }
  info(dim(`  Single-use link expires in ${Math.round(waitSeconds / 60)} min. Waiting for passkey registration…`));

  const ac = new AbortController();
  process.once("SIGINT", () => ac.abort());
  process.once("SIGTERM", () => ac.abort());
  try {
    const device = await hub.waitForPairing(pairing.token, ac.signal);
    if (!device) die("Nobody finished pairing in time.", "Run hush approvals pair --phone again.");
    info("");
    info(`${green("✓")} paired passkey ${bold(shown(device.name))} (${device.rpId})`);
    info(dim("  Keep approvals live with:  hush approvals listen --web  (or add --install to run in the background)"));
    if (ep.tls) {
      info(dim("  On a Tailnet broker (`hush serve --tailnet`), /approve is mounted automatically."));
    }
  } finally {
    hub.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/** On the requester: make a pairing code and wait for the approver to use it. */
async function pair(a: Args): Promise<void> {
  if (bool(a, "phone") || bool(a, "web")) return pairPhone(a);
  const relayArg = str(a, "relay");
  if (!relayArg) die("Which approval channel?", "Phone / other Mac passkey:  hush approvals pair --phone\nRelay:                      hush approvals pair --relay https://relay.example");
  let relay: string;
  try {
    relay = checkRelayUrl(relayArg);
  } catch (e) {
    die((e as Error).message);
  }
  const name = str(a, "name") ?? defaultDeviceName();
  // On a broker serving several people: whose device this is. Their broker
  // requests go to it; it answers nothing else.
  const forLogins = list(a, "for");
  if (forLogins.some((l) => !/^[^\s@]+@[^\s@]+$/.test(l))) die("--for takes tailnet logins, like you@example.com.");
  const waitSeconds = Math.min(Number(str(a, "timeout") ?? 600) || 600, 3600);
  const device = loadDevice(true)!;
  const secret = randomBytes(32);
  const boxes = pairingKeys(secret);
  const t = currentTransport();

  try {
    await t.post(relay, boxes.toApprover, makeHello(secret, device, "requester", name));
  } catch (e) {
    die(`Could not reach the relay: ${(e as Error).message}`);
  }
  const code = encodePairingCode({ relay, secret });
  info(bold("On the device that will approve (your laptop), run:"));
  info("");
  info(`  ${cyan(`hush approvals accept ${code}`)}`);
  if (!bool(a, "no-qr")) {
    const invert = bool(a, "qr-invert") || qrShouldInvert();
    info("");
    info(dim(`  or scan:${invert ? " (inverted for light terminal)" : " (pass --qr-invert on a light terminal)"}`));
    info(qrToTerminal(code, "M", 2, invert));
  }
  info("");
  info(dim(`  The code is a secret until it is used: whoever enters it first becomes an approver for this machine.`));
  info(dim(`  Waiting up to ${Math.round(waitSeconds / 60)} min…`));

  const deadline = Date.now() + waitSeconds * 1000;
  let after = 0;
  while (Date.now() < deadline) {
    let batch;
    try {
      batch = await t.read(relay, boxes.toRequester, after, Math.min(25, Math.ceil((deadline - Date.now()) / 1000)));
    } catch {
      await sleep(2000);
      continue;
    }
    after = batch.next;
    for (const m of batch.messages) {
      const hello = openHello(secret, m.body, "approver");
      if (!hello || hello.peer !== encodeSpk(device.signer.spk)) continue;
      const peer: Peer = {
        kind: "approver", name: hello.name, relay, toApprover: boxes.toApprover, toRequester: boxes.toRequester,
        x: hello.x, spk: hello.spk, pairedAt: new Date().toISOString(),
        ...(forLogins.length ? { for: forLogins } : {}),
      };
      savePeer(peer);
      info("");
      info(
        forLogins.length
          ? `${green("✓")} paired with ${bold(shown(hello.name))} — broker requests from ${forLogins.join(", ")} will go there`
          : `${green("✓")} paired with ${bold(shown(hello.name))} — approvals this machine cannot show will go there`,
      );
      info(`  safety number  ${pairingSafetyNumber(peer.spk, encodeSpk(device.signer.spk))}`);
      info(dim("  The other side shows the same number. If it does not, run hush approvals rm and pair again."));
      return;
    }
  }
  die("Nobody used the pairing code in time.", "Run hush approvals pair again.");
}

/** On the approver: use a pairing code from the requester. */
async function accept(a: Args): Promise<void> {
  const text = a._[1];
  if (!text) die("Which code?", "hush approvals accept hushpair1:…  (from hush approvals pair on the other machine)");
  let code;
  try {
    code = decodePairingCode(text);
  } catch (e) {
    die((e as Error).message);
  }
  const boxes = pairingKeys(code.secret);
  const t = currentTransport();
  const device = loadDevice(true)!;
  const name = str(a, "name") ?? defaultDeviceName();

  let requester = null;
  // The pairing request is normally there already; allow for a relay that is slow to show it.
  const deadline = Date.now() + Math.min(Number(str(a, "wait") ?? 30) || 30, 300) * 1000;
  while (!requester && Date.now() < deadline) {
    let batch;
    try {
      batch = await t.read(code.relay, boxes.toApprover, 0, 5);
    } catch (e) {
      die(`Could not reach the relay: ${(e as Error).message}`);
    }
    requester = batch.messages.map((m) => openHello(code.secret, m.body, "requester")).find(Boolean) ?? null;
  }
  if (!requester) die("The relay has no pairing request for that code.", "Codes last 10 minutes; run hush approvals pair again.");

  await t.post(code.relay, boxes.toRequester, makeHello(code.secret, device, "approver", name, requester.spk));
  savePeer({
    kind: "requester", name: requester.name, relay: code.relay, toApprover: boxes.toApprover, toRequester: boxes.toRequester,
    x: requester.x, spk: requester.spk, pairedAt: new Date().toISOString(),
  });
  info(`${green("✓")} paired with ${bold(shown(requester.name))} — it will send the approvals it cannot show here`);
  info(`  safety number  ${pairingSafetyNumber(requester.spk, encodeSpk(device.signer.spk))}`);
  info("");
  info(`  Keep ${cyan("hush approvals listen")} running here to answer them.`);
}

/** On the approver: answer requests with this machine's dialog, fingerprint, or paired phone/Mac passkey. */
async function listen(a: Args): Promise<void> {
  if (bool(a, "uninstall")) {
    try {
      const res = uninstallApprovalsDaemon();
      if (!res.removed) return info(dim(`No background approval listener installed (${res.unitPath}).`));
      return info(`${green("✓")} uninstalled background approval listener (${res.unitPath})`);
    } catch (e) {
      die((e as Error).message);
    }
  }

  const bio = str(a, "biometry", "preferred");
  if (bio !== "required" && bio !== "preferred" && bio !== "off") die(`--biometry is required, preferred or off, not "${bio}"`);
  const notifyArg = str(a, "notify-url");
  if (notifyArg) {
    try {
      saveNotifyUrl(checkNotifyUrl(notifyArg));
    } catch (e) {
      die((e as Error).message);
    }
  }

  const wantWeb = bool(a, "web") || bool(a, "phone") || loadWebAuthnDevices().length > 0;
  if (bool(a, "install")) {
    const fwd: string[] = ["--biometry", bio];
    if (wantWeb) fwd.push("--web");
    if (str(a, "port")) fwd.push("--port", str(a, "port")!);
    if (str(a, "host")) fwd.push("--host", str(a, "host")!);
    if (bool(a, "no-tls")) fwd.push("--no-tls");
    if (notifyArg) fwd.push("--notify-url", notifyArg);
    try {
      const installed = installApprovalsDaemon(fwd);
      info(`${green("✓")} installed background approval listener (${installed.manager})`);
      info(dim(`  unit:  ${installed.unitPath}`));
      info(dim(`  logs:  ${installed.logPath}`));
      info(dim("  Stop and remove it anytime:  hush approvals listen --uninstall"));
      return;
    } catch (e) {
      die((e as Error).message);
    }
  }

  const controller = new AbortController();
  process.once("SIGINT", () => controller.abort());
  process.once("SIGTERM", () => controller.abort());
  const requesters = loadPeers().filter((p) => p.kind === "requester");
  const passkeys = loadWebAuthnDevices();
  if (!requesters.length && !wantWeb) {
    die(
      "Nothing sends its approvals here yet.",
      "Pair a phone/other Mac (hush approvals pair --phone) or a remote server (hush approvals pair --relay <url>).",
    );
  }

  let webCleanup: (() => Promise<void>) | null = null;
  if (wantWeb) {
    const ep = resolveWebEndpoint(a);
    const hub = new WebAuthnHub({
      rpId: ep.rpId,
      origin: ep.origin,
      ...(notifyArg ? { notifyUrl: notifyArg } : {}),
      onEvent: (e) => {
        const when = new Date().toTimeString().slice(0, 8);
        if (e.kind === "request") info(`${dim(when)}  ${bold("passkey")} asks: ${shown(e.detail, 120)}`);
        else if (e.kind === "answered") info(`${dim(when)}  ${e.detail === "deny" ? red("denied") : green(`allowed (${e.detail})`)} ${dim(e.device ?? "")}`);
        else info(`${dim(when)}  ${yellow("!")} ${e.detail}`);
      },
    });
    const server = createWebAuthnServer(hub, ep.tls);
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(ep.port, ep.bindHost, () => resolve());
    });
    const bridge = await startLocalWebAuthnBridge(hub);
    setActiveWebAuthnHub(hub);
    info(`${bold("WebAuthn approvals")}  →  ${cyan(`${ep.origin}/approve`)}  ${dim(`(${passkeys.length} paired passkey${passkeys.length === 1 ? "" : "s"})`)}`);
    webCleanup = async () => {
      setActiveWebAuthnHub(null);
      hub.close();
      await bridge.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    };
  }

  if (requesters.length) {
    info(`${bold("Answering relay approvals")} for ${requesters.map((p) => shown(p.name)).join(", ")}  ${dim("Ctrl-C to stop")}`);
  } else {
    info(dim("  Local hush commands will prompt your paired phone / Mac passkey. Ctrl-C to stop."));
  }

  try {
    if (requesters.length) {
      await listenForRequests(
        async (r, peer) => {
          const result = await requestApproval(hushHome(), {
            action: r.action,
            summary: `${shown(peer.name, 40)}: ${r.summary}`,
            detail: [...r.detail, `from ${shown(r.host, 40)} through the relay`],
            scope: relayGrantScope(peer, r),
            ttlSeconds: r.ttlSeconds ?? 60,
            sessionGrant: r.ttlSeconds !== null,
            // Never serve from this listener's local cache: a cached hit has
            // via="cache" (mapped to "none"), which deadlocks biometry=required
            // requesters. Long-lived requesters already cache "session" locally.
            noCache: true,
            code: r.code,
            // A request that requires a fingerprint gets one, whatever this listener prefers.
            biometry: r.biometry ? "required" : bio,
            timeoutMs: Math.max(1000, r.expires - Date.now()),
            noRelay: true,
          });
          const decision = result.decision === "once" || result.decision === "session" ? result.decision : "deny";
          const via = result.via === "biometry" ? "biometry" : result.via === "dialog" ? "dialog" : "none";
          return { decision, via };
        },
        {
          signal: controller.signal,
          onEvent: (e) => {
            const when = new Date().toTimeString().slice(0, 8);
            if (e.kind === "request") info(`${dim(when)}  ${bold(shown(e.peer))} asks: ${shown(e.detail, 120)}`);
            else if (e.kind === "answered") info(`${dim(when)}  ${e.detail === "deny" ? red("denied") : green(`allowed (${e.detail})`)}`);
            else if (e.kind === "rejected") info(`${dim(when)}  ${yellow("!")} ${shown(e.peer)}: ${e.detail}`);
            else info(`${dim(when)}  ${yellow("!")} ${shown(e.peer)}: ${e.detail} — retrying`);
          },
        },
      );
    } else {
      await new Promise<void>((resolve) => controller.signal.addEventListener("abort", () => resolve(), { once: true }));
    }
  } catch (e) {
    die((e as Error).message);
  } finally {
    if (webCleanup) await webCleanup();
  }
}

/** `hush relay serve` — the reference relay. */
export async function cmdRelay(a: Args): Promise<void> {
  if (a._[0] !== "serve") die("hush relay serve [--port 8787] [--host 127.0.0.1]");
  const port = Number(str(a, "port") ?? 8787);
  const host = str(a, "host") ?? "127.0.0.1";
  if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port is a port number");
  const server = createRelayServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  const actual = typeof addr === "object" && addr ? addr.port : port;
  const shownHost = host.includes(":") ? `[${host}]` : host;
  info(`${bold("hush relay")}  →  http://${shownHost}:${actual}`);
  info(dim("  It stores sealed messages for up to 10 minutes and cannot read any of them."));
  if (host === "127.0.0.1" || host === "localhost") {
    info(dim(`  To reach it from a server:  ssh -R ${actual}:localhost:${actual} <server>`));
    info(dim(`  then there:                 hush approvals pair --relay http://localhost:${actual}`));
    // Tailscale gives the same relay an https address only your tailnet can
    // reach — no SSH session to keep open. Printed, never run: changing
    // someone's Tailscale config is theirs to do.
    const ts = tailnetName();
    if (ts) {
      const lines = tailnetRelayLines(ts, actual);
      info("");
      info(dim("  Or over your tailnet (Tailscale is running here):"));
      info(dim(`    here:                     ${lines.serve}`));
      info(dim(`    on any tailnet machine:   ${lines.pair}`));
    }
  } else {
    info(yellow("  Listening beyond this machine: put it behind https (hush refuses a plain-http relay that is not localhost)."));
  }
  info(dim("  Ctrl-C to stop."));
  await new Promise<void>((resolve) => {
    const stop = () => server.close(() => resolve());
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
}
