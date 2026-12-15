/**
 * Touch ID / Face ID gating.
 *
 * WHAT THIS IS: proof that a human with an enrolled fingerprint is physically
 * at the machine at the moment a credential is used. It stops an agent from
 * approving its own request, it stops someone walking up to an unlocked laptop,
 * and it turns "allow" from a click into something only you can do.
 *
 * WHAT THIS IS NOT: protection of the key at rest. The identity key still lives
 * in the login keychain, and anything running as you can read it without ever
 * calling this. Making the key itself unreadable requires a non-extractable
 * Secure Enclave key, which macOS will only permit to a binary signed with a
 * real Apple Developer ID. See docs/BIOMETRY.md for that path.
 *
 * The helper is compiled on demand, every time, into a private scratch folder
 * that only this process can write, so there is no prebuilt binary in the repo
 * and no native dependency at install time. It used to be compiled once into
 * `~/.hush/bin/` and reused while a stamp matched — but that path is inside the
 * user's own home, which is exactly where anything running as the user can
 * write, so a program could have replaced it and answered "ok" without a finger
 * ever touching the sensor. Nothing is trusted from disk now: the binary is
 * built from hush's own source each time this process needs it, and the only
 * copies on disk are ones this process just made.
 */
import { execFile, execFileSync, spawn } from "node:child_process";
import { platform } from "node:os";
import { asset } from "./assets.ts";
import { buildSwiftHelper, helperUnchanged } from "./swift.ts";
import { powershellPath, scrubbedSystemEnv } from "./platform.ts";

export type BiometryMode = "off" | "preferred" | "required";
export type BiometryResult = "ok" | "denied" | "unavailable";

/** Per-process cache: one compile per platform, however many times we ask. */
let compiled: { plat: string; result: { ok: boolean; reason?: string; path?: string; sha256?: string } } | null = null;

/** Test seam: forget the compile done by this process. Real callers never need it. */
export function resetBiometryCache(): void {
  compiled = null;
}

/**
 * Build the helper, from hush's own Swift source, into a folder only this
 * process can write.
 *
 * The result is cached for the life of the process — a long-lived MCP server
 * or `hush ui` compiles once, a one-shot command compiles once — so the price
 * of not trusting a binary on disk is paid per process, not per approval.
 *
 * `plat` is a parameter only so the non-macOS answer can be checked from a mac,
 * which is the only machine this is ever developed on. Removing the platform
 * check is invisible here and turns every Linux install into a swiftc error, so
 * "untestable on this host" was not a good enough reason to leave it uncovered.
 */
export function ensureHelper(plat: string = platform()): { ok: boolean; reason?: string; path?: string } {
  // Escape hatch for headless machines, CI, and tests.
  if (process.env.HUSH_BIOMETRY === "off") return { ok: false, reason: OFF_REASON };
  if (plat === "win32") {
    const ps = powershellPath();
    return ps ? { ok: true, path: ps } : { ok: false, reason: "Windows PowerShell not found for Windows Hello" };
  }
  if (plat !== "darwin") {
    return { ok: false, reason: "local biometry is macOS (Touch ID) and Windows (Windows Hello); on Linux pair a phone passkey with `hush approvals pair --phone`" };
  }
  if (compiled?.plat === plat) {
    if (!compiled.result.ok || helperUnchanged(compiled.result)) return compiled.result;
    // Replaced since this process built it. Nothing that file says is
    // believed: this approval fails, and the next one builds afresh.
    compiled = null;
    return { ok: false, reason: "the Touch ID helper changed on disk after hush built it" };
  }

  const source = asset("touchid");
  if (!source) return { ok: false, reason: "the Touch ID helper's source is missing from this copy of hush" };
  // Built by a compiler the caller cannot choose, from hush's own source, into
  // a folder only this process can write (swift.ts).
  const built = buildSwiftHelper("touchid", source);
  return (compiled = { plat, result: built }).result;
}

export interface BiometryStatus {
  available: boolean;
  kind: "Touch ID" | "Face ID" | "Windows Hello" | "none";
  reason?: string;
}

const WIN_HELLO_CHECK =
  "Add-Type -AssemblyName System.Runtime.WindowsRuntime; " +
  "$null=[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; " +
  "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; " +
  "$op=[Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync(); " +
  "$t=$asTask.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null,@($op)); " +
  "$t.Wait(); [Console]::Out.Write($t.Result.ToString())";

const WIN_HELLO_AUTH =
  "$msg=[Console]::In.ReadToEnd(); " +
  "Add-Type -AssemblyName System.Runtime.WindowsRuntime; " +
  "$null=[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; " +
  "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; " +
  "$op=[Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($msg); " +
  "$t=$asTask.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerificationResult]).Invoke($null,@($op)); " +
  "$t.Wait(); [Console]::Out.Write($t.Result.ToString())";

/**
 * Seam for tests, and only for tests.
 *
 * The exit statuses that matter most — a cancelled prompt, a machine with no
 * enrolled finger — cannot be produced on demand. Injecting the program is the
 * only way to cover them. Deliberately *not* an environment variable: an
 * ambient `HUSH_TOUCHID_HELPER=/tmp/fake` would be a switch that makes every
 * fingerprint check succeed, which anything running as you could set. A
 * parameter can only be supplied by a caller inside this process, and no
 * production caller supplies one.
 */
export interface BiometryDeps {
  helperPath?: string;
  platform?: () => string;
}

const OFF_REASON = "disabled by HUSH_BIOMETRY=off";

/**
 * Which program to run. The injected path is a test seam; the opt-out is
 * checked here too, so a stubbed helper cannot make `HUSH_BIOMETRY=off` look
 * ignored — the escape hatch has to win wherever it is set.
 */
const helperFor = (deps: BiometryDeps): { ok: boolean; reason?: string; path?: string } => {
  if (process.env.HUSH_BIOMETRY === "off") return { ok: false, reason: OFF_REASON };
  if (deps.helperPath) return { ok: true, path: deps.helperPath };
  return ensureHelper(deps.platform ? deps.platform() : platform());
};

export function biometryStatus(deps: BiometryDeps = {}): BiometryStatus {
  const helper = helperFor(deps);
  if (!helper.ok) return { available: false, kind: "none", reason: helper.reason };
  const plat = deps.platform ? deps.platform() : platform();
  if (!deps.helperPath && plat === "win32") {
    try {
      const out = execFileSync(helper.path!, ["-NoProfile", "-NonInteractive", "-Command", WIN_HELLO_CHECK], {
        encoding: "utf8",
        windowsHide: true,
        env: scrubbedSystemEnv("windows-ps"),
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 10_000,
      }).trim();
      if (out === "Available") return { available: true, kind: "Windows Hello" };
      return { available: false, kind: "none", reason: `Windows Hello is ${out || "unavailable"}` };
    } catch {
      return { available: false, kind: "none", reason: "Windows Hello is unavailable" };
    }
  }
  try {
    const env = deps.helperPath ? process.env : scrubbedSystemEnv("macos-helper");
    const out = execFileSync(helper.path!, ["check"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], env }).trim();
    const [can, type] = out.split(/\s+/);
    if (can !== "yes") return { available: false, kind: "none", reason: "no fingerprint enrolled" };
    return { available: true, kind: type === "2" ? "Face ID" : "Touch ID" };
  } catch {
    return { available: false, kind: "none", reason: "no fingerprint enrolled, or biometry is locked out" };
  }
}

/**
 * Prompt for a fingerprint or Windows Hello verification. `reason` is shown
 * verbatim in the system sheet, so it must name the actual action.
 */
export function authenticate(
  reason: string,
  timeoutMs = 60_000,
  deps: BiometryDeps = {},
): Promise<BiometryResult> {
  const helper = helperFor(deps);
  if (!helper.ok) return Promise.resolve("unavailable");
  const plat = deps.platform ? deps.platform() : platform();
  if (!deps.helperPath && plat === "win32") {
    return new Promise((res) => {
      const child = spawn(helper.path!, ["-NoProfile", "-NonInteractive", "-Command", WIN_HELLO_AUTH], {
        windowsHide: true,
        env: scrubbedSystemEnv("windows-ps"),
        stdio: ["pipe", "pipe", "ignore"],
      });
      let out = "";
      let settled = false;
      const done = (r: BiometryResult) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        res(r);
      };
      const timer = setTimeout(() => {
        child.kill();
        done("denied");
      }, timeoutMs);
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (d: string) => (out += d));
      child.on("error", () => done("unavailable"));
      child.on("close", () => {
        const v = out.trim();
        if (v === "Verified") return done("ok");
        if (v === "DeviceNotPresent" || v === "NotConfiguredForUser" || v === "DisabledByPolicy") return done("unavailable");
        done("denied");
      });
      child.stdin.end(reason);
    });
  }

  const env = deps.helperPath ? process.env : scrubbedSystemEnv("macos-helper");
  return new Promise((res) => {
    execFile(helper.path!, ["auth", reason], { timeout: timeoutMs, env }, (err) => {
      if (!err) return res("ok");
      const code = (err as NodeJS.ErrnoException & { code?: number }).code;
      res(code === 2 ? "unavailable" : "denied");
    });
  });
}
