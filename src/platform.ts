/**
 * What is different on Windows (F-7, beta), in one place.
 *
 * - Programs hush trusts to draw a dialog or copy to the clipboard are resolved
 *   under %SystemRoot%\System32 — a directory an ordinary user cannot write —
 *   and always run by absolute path, the same rule the POSIX side follows with
 *   root-owned /usr/bin.
 * - A file mode means little to NTFS, so a file that holds a secret is also
 *   restricted with icacls to the current user alone.
 * - Node refuses to spawn a `.cmd` or `.bat` file directly (they need cmd.exe),
 *   and `npm`, `pnpm` and friends are exactly that on Windows. So those go
 *   through cmd.exe with every argument escaped for it — the rules cross-spawn
 *   uses, reproduced here because hush has no dependencies.
 */
import { spawnSync } from "node:child_process";
import { constants, lstatSync, openSync, statSync } from "node:fs";
import { join, posix, win32 } from "node:path";

export const isWindows = (platform: string = process.platform): boolean => platform === "win32";

/**
 * The Windows folder, decided without trusting the environment's say-so.
 *
 * %SystemRoot% is an environment variable, and the environment belongs to
 * whoever started this process — the gated agent included. Taken as given, it
 * chose which powershell.exe received the private identity key on its way
 * into DPAPI, and which program drew the approval dialog. So C:\Windows is
 * the answer wherever it exists, and the variable is consulted only on a
 * machine without one — Windows installed on another drive — and even then
 * only when it names `<drive>:\Windows`, never a folder of the caller's.
 */
export function windowsRoot(env: NodeJS.ProcessEnv = process.env, exists: (p: string) => boolean = isDirectory): string {
  const standard = "C:\\Windows";
  if (exists(standard)) return standard;
  const claimed = env.SystemRoot || env.SYSTEMROOT;
  return claimed && /^[A-Za-z]:\\Windows$/i.test(claimed) ? claimed : standard;
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** A program under the Windows folder's System32, if it is there as a regular file. */
export function system32(...parts: string[]): string | null {
  const path = join(windowsRoot(), "System32", ...parts);
  try {
    return statSync(path).isFile() ? path : null;
  } catch {
    return null;
  }
}

/** Windows PowerShell 5.1, which every supported Windows ships. */
export const powershellPath = (): string | null => system32("WindowsPowerShell", "v1.0", "powershell.exe");

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * How to show a folder in the system's file manager — Finder, Explorer, or
 * the Linux desktop's own through xdg-open — by a fixed path, never one looked
 * up on PATH. Null where there is none.
 */
export function fileManagerCommand(
  folder: string,
  platform: string = process.platform,
  exists: (p: string) => boolean = isFile,
): { cmd: string; args: string[] } | null {
  // `-R` reveals the folder in Finder without ever launching a macOS bundle (.app, .workflow, …).
  if (platform === "darwin") return exists("/usr/bin/open") ? { cmd: "/usr/bin/open", args: ["-R", folder] } : null;
  if (platform === "win32") {
    const explorer = win32.join(windowsRoot(), "explorer.exe");
    return exists(explorer) ? { cmd: explorer, args: [folder] } : null;
  }
  // Linux paths whatever machine builds them: path.join would give \usr\bin on Windows.
  const xdg = ["/usr/bin", "/bin", "/usr/local/bin"].map((d) => posix.join(d, "xdg-open")).find(exists);
  return xdg ? { cmd: xdg, args: [folder] } : null;
}

/**
 * Minimal allowlisted environment for OS-owned helpers and dialog binaries so
 * caller-controlled loader/runtime variables (DYLD_*, LD_*, GTK_MODULES,
 * QT_PLUGIN_PATH, COR_PROFILER*, PSModulePath) can never inject code into
 * a trust-boundary helper.
 */
export function scrubbedSystemEnv(
  kind: "macos-helper" | "dialog-posix" | "windows-ps",
  source: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const pick = (keys: readonly string[], base: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => {
    const env: NodeJS.ProcessEnv = { ...base };
    for (const k of keys) if (source[k] !== undefined) env[k] = source[k];
    return env;
  };
  if (kind === "macos-helper") {
    return pick(["HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE"], { PATH: "/usr/bin:/bin:/usr/sbin:/sbin" });
  }
  if (kind === "windows-ps") {
    const root = windowsRoot(source);
    return pick(["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERNAME", "USERDOMAIN", "PATHEXT"], {
      SystemRoot: root,
      WINDIR: root,
      PATH: `${root}\\System32;${root};${root}\\System32\\WindowsPowerShell\\v1.0`,
    });
  }
  // POSIX desktop dialogs (osascript, zenity, kdialog): keep only display/session vars.
  return pick(
    ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "XDG_CURRENT_DESKTOP"],
    { PATH: "/usr/bin:/bin:/usr/sbin:/sbin" },
  );
}

/**
 * Make a file readable by its owner only. A no-op off Windows, where the 0600
 * mode it was created with already does this.
 */
export function restrictToOwner(path: string, platform: string = process.platform): boolean {
  if (!isWindows(platform)) return true;
  const icacls = system32("icacls.exe");
  if (!icacls) return false;
  // Resolve the real account/SID from whoami.exe rather than trusting env USERNAME/USERDOMAIN.
  let principal: string | null = null;
  const whoami = system32("whoami.exe");
  if (whoami) {
    const w = spawnSync(whoami, ["/user", "/fo", "csv", "/nh"], {
      encoding: "utf8",
      windowsHide: true,
      env: scrubbedSystemEnv("windows-ps"),
    });
    const m = w.status === 0 ? w.stdout.match(/","(S-[0-9-]+)"/) : null;
    if (m) principal = `*${m[1]}`;
  }
  if (!principal) {
    const user = process.env.USERNAME;
    if (!user || /[\r\n\0]/.test(user)) return false;
    principal = process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${user}` : user;
  }
  const r = spawnSync(icacls, [path, "/inheritance:r", "/grant:r", `${principal}:F`], {
    stdio: "ignore",
    windowsHide: true,
    env: scrubbedSystemEnv("windows-ps"),
  });
  return r.status === 0;
}

/**
 * Open `path` for writing or appending, refusing a link at that path in the
 * same call (O_NOFOLLOW) rather than checking first and opening after — a
 * check and an open are two moments, and a link swapped in between them
 * would send the write wherever it points. Where the platform has no
 * O_NOFOLLOW (Windows), the check-then-open is the best there is.
 */
export function openNoFollow(path: string, how: "write" | "append", mode = 0o600): number {
  const base = constants.O_WRONLY | constants.O_CREAT | (how === "write" ? constants.O_TRUNC : constants.O_APPEND);
  const refuse = () => new Error(`${path} is not a regular file — it is a link or a device. Remove it and try again.`);
  if (constants.O_NOFOLLOW === undefined) {
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (st && !st.isFile()) throw refuse();
    return openSync(path, base, mode);
  }
  try {
    return openSync(path, base | constants.O_NOFOLLOW, mode);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ELOOP") throw refuse();
    throw e;
  }
}

// ------------------------------------------------------ spawning on Windows

const META = /([()\][%!^"`<>&|;, *?])/g;

/** Escape one argument for a cmd.exe command line (cross-spawn's rules, linear regexes). */
export function escapeCmdArgument(arg: string, doubleEscapeMetaChars: boolean): string {
  let a = String(arg);
  if (/[\r\n\0]/.test(a)) {
    throw new Error("Refused: a Windows batch command argument cannot contain line breaks or NUL bytes.");
  }
  // Backslashes before a quote are doubled, and the quote is escaped (linear time).
  a = a.replace(/(\\*)"/g, '$1$1\\"');
  // Trailing backslashes are doubled so they do not escape the closing quote.
  a = a.replace(/(\\+)$/, "$1$1");
  a = `"${a}"`;
  a = a.replace(META, "^$1");
  // A batch file parses its arguments a second time.
  if (doubleEscapeMetaChars) a = a.replace(META, "^$1");
  return a;
}

export const escapeCmdCommand = (cmd: string): string => {
  if (/[\r\n\0]/.test(cmd)) {
    throw new Error("Refused: a Windows batch command cannot contain line breaks or NUL bytes.");
  }
  return cmd.replace(META, "^$1");
};

/**
 * How to spawn `command args…` so that it works on this platform: unchanged,
 * except a Windows `.cmd`/`.bat`, which goes through System32's cmd.exe with
 * every argument escaped — never `shell: true` and never caller-controlled ComSpec.
 */
export function spawnPlan(
  command: string,
  args: string[],
  platform: string = process.platform,
): { command: string; args: string[]; windowsVerbatimArguments?: boolean } {
  if (!isWindows(platform) || !/\.(cmd|bat)$/i.test(command)) return { command, args };
  const shellCommand = [escapeCmdCommand(command), ...args.map((x) => escapeCmdArgument(x, true))].join(" ");
  const cmdExe = system32("cmd.exe") ?? win32.join(windowsRoot(), "System32", "cmd.exe");
  return { command: cmdExe, args: ["/d", "/s", "/c", `"${shellCommand}"`], windowsVerbatimArguments: true };
}
