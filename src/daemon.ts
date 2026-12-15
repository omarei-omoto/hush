/**
 * Background daemon installation for `hush approvals listen --install` (#11).
 *
 * macOS: LaunchAgent at `~/Library/LaunchAgents/dev.tryhush.approvals.plist`
 * Linux: systemd user unit at `~/.config/systemd/user/hush-approvals.service`
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, unlinkSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, join, resolve } from "node:path";
import { writeFileAtomic } from "./vault-files.ts";

export const LAUNCHD_LABEL = "dev.tryhush.approvals";
export const SYSTEMD_SERVICE = "hush-approvals.service";
export const DEVICES_LAUNCHD_LABEL = "dev.tryhush.devices";
export const DEVICES_SYSTEMD_SERVICE = "hush-devices.service";

export interface DaemonSpec {
  /** Absolute path to the executable (`process.execPath`). */
  program: string;
  /** Arguments passed after `program` (includes entry script when run via Node). */
  args: string[];
  logPath: string;
  errPath: string;
  envPath?: string;
}

const xmlEscape = (s: string): string =>
  s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

export function renderLaunchdPlist(spec: DaemonSpec, label = LAUNCHD_LABEL): string {
  const argv = [spec.program, ...spec.args]
    .map((a) => `    <string>${xmlEscape(a)}</string>`)
    .join("\n");
  const envBlock = spec.envPath
    ? `  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${xmlEscape(spec.envPath)}</string>
  </dict>\n`
    : "";
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${xmlEscape(label)}</string>
  <key>ProgramArguments</key>
  <array>
${argv}
  </array>
${envBlock}  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${xmlEscape(spec.logPath)}</string>
  <key>StandardErrorPath</key>
  <string>${xmlEscape(spec.errPath)}</string>
</dict>
</plist>
`;
}

/** Quote a single systemd ExecStart token safely per systemd.syntax(7). */
function systemdQuote(token: string): string {
  const escaped = token
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/%/g, "%%")
    .replace(/\$/g, () => "$$")
    .replace(/[\r\n]/g, " ");
  return `"${escaped}"`;
}

export function renderSystemdUnit(spec: DaemonSpec, description = "hush approvals listener"): string {
  const execStart = [spec.program, ...spec.args].map(systemdQuote).join(" ");
  const envLine = spec.envPath ? `Environment=${systemdQuote(`PATH=${spec.envPath}`)}\n` : "";
  return `[Unit]
Description=${description}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${execStart}
${envLine}Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`;
}

/** Resolve how to invoke this exact hush binary / CLI script from a service manager. */
export function resolveHushInvocation(cliArgs: string[]): { program: string; args: string[] } {
  const execPath = resolve(process.execPath);
  const entry = process.argv[1];
  // Standalone Bun binary: process.argv[1] is either missing, virtual /$bunfs/, or not a JS/TS file on disk.
  const isScript = Boolean(entry && /\.[cm]?[jt]s$/.test(entry) && existsSync(entry));
  return isScript
    ? { program: execPath, args: [resolve(entry!), ...cliArgs] }
    : { program: execPath, args: cliArgs };
}

export interface DaemonInstallResult {
  manager: "launchd" | "systemd";
  unitPath: string;
  logPath: string;
}

export function installApprovalsDaemon(
  listenArgs: string[],
  opts: { home?: string; os?: string; dryRun?: boolean } = {},
): DaemonInstallResult {
  const os = opts.os ?? platform();
  const home = opts.home ?? homedir();
  const inv = resolveHushInvocation(["approvals", "listen", ...listenArgs]);
  const logDir = os === "darwin" ? join(home, "Library", "Logs") : join(home, ".hush", "logs");
  const logPath = join(logDir, "hush-approvals.log");
  const errPath = join(logDir, "hush-approvals.err.log");
  const spec: DaemonSpec = {
    program: inv.program,
    args: inv.args,
    logPath,
    errPath,
    envPath: process.env.PATH,
  };

  if (os === "darwin") {
    const unitPath = join(home, "Library", "LaunchAgents", `${LAUNCHD_LABEL}.plist`);
    mkdirSync(dirname(unitPath), { recursive: true });
    mkdirSync(logDir, { recursive: true });
    writeFileAtomic(unitPath, renderLaunchdPlist(spec), 0o644);
    if (!opts.dryRun) {
      const domain = `gui/${process.getuid?.() ?? 501}`;
      try {
        execFileSync("launchctl", ["bootout", domain, unitPath], { stdio: "ignore", timeout: 10_000 });
      } catch { /* not loaded yet */ }
      execFileSync("launchctl", ["bootstrap", domain, unitPath], { stdio: "pipe", timeout: 10_000 });
    }
    return { manager: "launchd", unitPath, logPath };
  }

  if (os === "linux") {
    const unitPath = join(home, ".config", "systemd", "user", SYSTEMD_SERVICE);
    mkdirSync(dirname(unitPath), { recursive: true });
    writeFileAtomic(unitPath, renderSystemdUnit(spec), 0o644);
    if (!opts.dryRun) {
      execFileSync("systemctl", ["--user", "daemon-reload"], { stdio: "pipe", timeout: 10_000 });
      execFileSync("systemctl", ["--user", "enable", "--now", SYSTEMD_SERVICE], { stdio: "pipe", timeout: 10_000 });
    }
    return { manager: "systemd", unitPath, logPath };
  }

  throw new Error(`Background service installation is supported on macOS (launchd) and Linux (systemd --user), not ${os}.`);
}

export function uninstallApprovalsDaemon(opts: { home?: string; os?: string; dryRun?: boolean } = {}): { removed: boolean; unitPath: string } {
  const os = opts.os ?? platform();
  const home = opts.home ?? homedir();
  if (os === "darwin") {
    const unitPath = join(home, "Library", "LaunchAgents", `${LAUNCHD_LABEL}.plist`);
    if (!opts.dryRun) {
      const domain = `gui/${process.getuid?.() ?? 501}`;
      try {
        execFileSync("launchctl", ["bootout", domain, unitPath], { stdio: "ignore", timeout: 10_000 });
      } catch { /* already unloaded */ }
    }
    if (!existsSync(unitPath)) return { removed: false, unitPath };
    unlinkSync(unitPath);
    return { removed: true, unitPath };
  }
  if (os === "linux") {
    const unitPath = join(home, ".config", "systemd", "user", SYSTEMD_SERVICE);
    if (!opts.dryRun) {
      try {
        execFileSync("systemctl", ["--user", "disable", "--now", SYSTEMD_SERVICE], { stdio: "ignore", timeout: 10_000 });
      } catch { /* already disabled */ }
    }
    if (!existsSync(unitPath)) return { removed: false, unitPath };
    unlinkSync(unitPath);
    if (!opts.dryRun) {
      try {
        execFileSync("systemctl", ["--user", "daemon-reload"], { stdio: "ignore", timeout: 10_000 });
      } catch { /* ignore */ }
    }
    return { removed: true, unitPath };
  }
  throw new Error(`Background service removal is supported on macOS and Linux, not ${os}.`);
}

export function installDevicesDaemon(
  serveArgs: string[],
  opts: { home?: string; os?: string; dryRun?: boolean } = {},
): DaemonInstallResult {
  const os = opts.os ?? platform();
  const home = opts.home ?? homedir();
  const inv = resolveHushInvocation(["devices", "serve", ...serveArgs]);
  const logDir = os === "darwin" ? join(home, "Library", "Logs") : join(home, ".hush", "logs");
  const logPath = join(logDir, "hush-devices.log");
  const errPath = join(logDir, "hush-devices.err.log");
  const spec: DaemonSpec = { program: inv.program, args: inv.args, logPath, errPath, envPath: process.env.PATH };

  if (os === "darwin") {
    const unitPath = join(home, "Library", "LaunchAgents", `${DEVICES_LAUNCHD_LABEL}.plist`);
    mkdirSync(dirname(unitPath), { recursive: true });
    mkdirSync(logDir, { recursive: true });
    writeFileAtomic(unitPath, renderLaunchdPlist(spec, DEVICES_LAUNCHD_LABEL), 0o644);
    if (!opts.dryRun) {
      const domain = `gui/${process.getuid?.() ?? 501}`;
      try {
        execFileSync("launchctl", ["bootout", domain, unitPath], { stdio: "ignore", timeout: 10_000 });
      } catch { /* not loaded yet */ }
      execFileSync("launchctl", ["bootstrap", domain, unitPath], { stdio: "pipe", timeout: 10_000 });
    }
    return { manager: "launchd", unitPath, logPath };
  }

  if (os === "linux") {
    const unitPath = join(home, ".config", "systemd", "user", DEVICES_SYSTEMD_SERVICE);
    mkdirSync(dirname(unitPath), { recursive: true });
    writeFileAtomic(unitPath, renderSystemdUnit(spec, "hush trusted devices mesh"), 0o644);
    if (!opts.dryRun) {
      execFileSync("systemctl", ["--user", "daemon-reload"], { stdio: "pipe", timeout: 10_000 });
      execFileSync("systemctl", ["--user", "enable", "--now", DEVICES_SYSTEMD_SERVICE], { stdio: "pipe", timeout: 10_000 });
    }
    return { manager: "systemd", unitPath, logPath };
  }

  throw new Error(`Background service installation is supported on macOS (launchd) and Linux (systemd --user), not ${os}.`);
}

export function uninstallDevicesDaemon(opts: { home?: string; os?: string; dryRun?: boolean } = {}): { removed: boolean; unitPath: string } {
  const os = opts.os ?? platform();
  const home = opts.home ?? homedir();
  if (os === "darwin") {
    const unitPath = join(home, "Library", "LaunchAgents", `${DEVICES_LAUNCHD_LABEL}.plist`);
    if (!opts.dryRun) {
      const domain = `gui/${process.getuid?.() ?? 501}`;
      try {
        execFileSync("launchctl", ["bootout", domain, unitPath], { stdio: "ignore", timeout: 10_000 });
      } catch { /* already unloaded */ }
    }
    if (!existsSync(unitPath)) return { removed: false, unitPath };
    unlinkSync(unitPath);
    return { removed: true, unitPath };
  }
  if (os === "linux") {
    const unitPath = join(home, ".config", "systemd", "user", DEVICES_SYSTEMD_SERVICE);
    if (!opts.dryRun) {
      try {
        execFileSync("systemctl", ["--user", "disable", "--now", DEVICES_SYSTEMD_SERVICE], { stdio: "ignore", timeout: 10_000 });
      } catch { /* already disabled */ }
    }
    if (!existsSync(unitPath)) return { removed: false, unitPath };
    unlinkSync(unitPath);
    if (!opts.dryRun) {
      try {
        execFileSync("systemctl", ["--user", "daemon-reload"], { stdio: "ignore", timeout: 10_000 });
      } catch { /* ignore */ }
    }
    return { removed: true, unitPath };
  }
  throw new Error(`Background service removal is supported on macOS and Linux, not ${os}.`);
}
