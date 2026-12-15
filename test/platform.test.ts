/**
 * F-7: the Windows paths, exercised from any platform through the same seams
 * the Linux dialog tests use. The real thing runs in CI's Windows job.
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { escapeCmdArgument, spawnPlan, restrictToOwner } from "../src/platform.ts";
import { onPath } from "../src/which.ts";
import { detectBackend, folderPickerArgs, powershellApprovalScript, powershellFolderScript, powershellSecretScript } from "../src/dialogs.ts";
import { clipboardCandidates } from "../src/clipboard.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.ts");

describe("F-7: spawning a .cmd without handing cmd.exe anything unescaped", () => {
  test("off Windows, and for a real .exe, the command is untouched", () => {
    assert.deepEqual(spawnPlan("/usr/bin/env", ["a b"], "darwin"), { command: "/usr/bin/env", args: ["a b"] });
    assert.deepEqual(spawnPlan("C:\\node\\node.exe", ["-v"], "win32"), { command: "C:\\node\\node.exe", args: ["-v"] });
  });

  test("a .cmd goes through cmd.exe, verbatim, with every argument quoted and metacharacters escaped", () => {
    const p = spawnPlan("C:\\npm\\npm.cmd", ["run", "dev & calc.exe", 'say "hi"', "100%"], "win32");
    assert.equal(p.windowsVerbatimArguments, true);
    assert.deepEqual(p.args.slice(0, 3), ["/d", "/s", "/c"]);
    const line = p.args[3];
    assert.ok(!/[^^]&/.test(line), "an unescaped & reached cmd.exe: " + line);
    assert.ok(!/[^^]%/.test(line), "an unescaped % reached cmd.exe: " + line);
    // A batch file re-parses its arguments, so each is escaped twice.
    assert.match(line, /\^\^\^"run\^\^\^"/);
  });

  test("the argument escaping follows the rules for quotes and trailing backslashes", () => {
    assert.equal(escapeCmdArgument("plain", false), '^"plain^"');
    assert.equal(escapeCmdArgument('a"b', false), '^"a\\^"b^"');
    assert.equal(escapeCmdArgument("dir\\", false), '^"dir\\\\^"');
    assert.equal(escapeCmdArgument("x&y", true), '^^^"x^^^&y^^^"');
  });
});

describe("F-7: finding a program on Windows", () => {
  test("npm.cmd wins over the plain npm shell script beside it, and node.exe is taken as named", () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-win-path-"));
    for (const f of ["npm", "npm.cmd", "node.exe"]) {
      writeFileSync(join(dir, f), "x");
      chmodSync(join(dir, f), 0o755);
    }
    const prev = process.env.PATHEXT;
    process.env.PATHEXT = ".COM;.EXE;.BAT;.CMD";
    try {
      assert.equal(onPath("npm", dir, "win32"), join(dir, "npm.cmd"));
      assert.equal(onPath("node.exe", dir, "win32"), join(dir, "node.exe"));
      // The POSIX branch splits PATH on ":", so it can only be simulated with a
      // POSIX path: on a real Windows runner, dir is "C:\…" and the drive
      // letter would split it. (No Mac has drive letters.)
      if (process.platform !== "win32") assert.equal(onPath("npm", dir, "darwin"), join(dir, "npm"));
    } finally {
      if (prev === undefined) delete process.env.PATHEXT;
      else process.env.PATHEXT = prev;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("restricting a file to its owner is a no-op where the mode already does it", () => {
    assert.equal(restrictToOwner("/nonexistent", "darwin"), true);
  });

  test("the Windows clipboard is clip.exe", () => {
    assert.deepEqual(clipboardCandidates("win32").map((c) => c.cmd), ["clip"]);
  });
});

describe("F-7: the Windows approval dialog", () => {
  const evil = `'); Remove-Item C:\\ -Recurse; ('`;

  test("the request travels as base64 JSON: none of its text is ever part of the script", () => {
    const script = powershellApprovalScript(
      { summary: `Run: ${evil}`, detail: [evil], code: "4321", ttlLabel: "Allow 15 min" },
      60_000,
    );
    assert.ok(!script.includes("Remove-Item"), "request text reached the script");
    const payload = script.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/)![1];
    const req = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
    assert.match(req.body, /Remove-Item/);
    assert.match(req.body, /Approval code: 4321/);
    assert.equal(req.ttl, "Allow 15 min");
    assert.ok(!powershellSecretScript({ title: evil, lines: [evil], label: "K" }, 1000).includes("Remove-Item"));
  });

  test("on Windows the backend is PowerShell, run by the path it was resolved to, and its answer is read", { skip: process.platform === "win32" && "the stand-in is a POSIX shell script; CI's Windows job runs the real dialog path" }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "hush-win-ps-"));
    const fake = join(dir, "powershell.exe");
    // A stand-in for powershell.exe: checks it was given an encoded command and
    // answers as the real script would.
    writeFileSync(fake, `#!/bin/sh\ncase "$*" in *-EncodedCommand*) printf once;; *) printf deny;; esac\n`);
    chmodSync(fake, 0o755);
    const backend = detectBackend({ env: {}, platform: () => "win32", resolveProgram: (c) => (c === "powershell" ? fake : null) });
    assert.equal(backend?.name, "powershell");
    assert.equal(backend?.program, fake);
    assert.equal(await backend!.approve({ summary: "Run", detail: [], code: "1", ttlLabel: null }, 5000), "once");
    assert.equal(detectBackend({ env: { HUSH_NO_DIALOG: "1" }, platform: () => "win32", resolveProgram: () => fake }), null);
    assert.equal(detectBackend({ env: {}, platform: () => "win32", resolveProgram: () => null }), null);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("F-7: the PowerShell shell hook", () => {
  test("loads values as JSON and never evaluates them", () => {
    const r = spawnSync(process.execPath, [CLI, "hook", "powershell"], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
    assert.equal(r.status, 0);
    assert.match(r.stdout, /ConvertFrom-Json/);
    assert.match(r.stdout, /_hush_unload/);
    assert.doesNotMatch(r.stdout, /Invoke-Expression|iex /i);
  });
});

test("the Windows folder is never one the environment points at (review F33, F15)", async () => {
  const { windowsRoot, powershellPath } = await import("../src/platform.ts");
  const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const yes = () => true;
  const no = () => false;
  // Where C:\Windows exists, it is the answer whatever the variable says.
  assert.equal(windowsRoot({ SystemRoot: "C:\\Users\\me\\evil" }, yes), "C:\\Windows");
  assert.equal(windowsRoot({ SystemRoot: "D:\\Windows" }, yes), "C:\\Windows");
  // Without one, only a "<drive>:\Windows" claim is believed.
  assert.equal(windowsRoot({ SystemRoot: "D:\\Windows" }, no), "D:\\Windows");
  assert.equal(windowsRoot({ SystemRoot: "D:\\Users\\me\\Windows" }, no), "C:\\Windows");
  assert.equal(windowsRoot({ SystemRoot: "\\\\server\\share\\Windows" }, no), "C:\\Windows");
  assert.equal(windowsRoot({}, no), "C:\\Windows");

  // End to end: a planted powershell.exe under a SystemRoot the caller chose is never returned.
  const dir = mkdtempSync(join(tmpdir(), "hush-sysroot-"));
  const saved = process.env.SystemRoot;
  try {
    mkdirSync(join(dir, "System32", "WindowsPowerShell", "v1.0"), { recursive: true });
    writeFileSync(join(dir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "planted");
    process.env.SystemRoot = dir;
    assert.ok(!(powershellPath() ?? "").startsWith(dir), "the planted powershell.exe was chosen");
  } finally {
    if (saved === undefined) delete process.env.SystemRoot;
    else process.env.SystemRoot = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("the app's folder picker on Windows", () => {
  test("Windows runs it through Windows PowerShell, -STA, with the request as data", () => {
    const args = folderPickerArgs("powershell", "Pick one", "C:\\Users\\me\\Ünïcode");
    assert.ok(args.includes("-STA"), "a COM dialog needs a single-threaded apartment");
    const script = Buffer.from(args[args.indexOf("-EncodedCommand") + 1], "base64").toString("utf16le");
    assert.equal(script, powershellFolderScript("Pick one", "C:\\Users\\me\\Ünïcode"));
  });

  // The real thing: Windows PowerShell 5.1 compiles the picker's C# (C# 5, the
  // compiler Add-Type uses there) and parses the whole script. No window opens.
  test("Windows PowerShell 5.1 compiles the picker and parses its script", { skip: process.platform !== "win32" }, async () => {
    const { powershellPath } = await import("../src/platform.ts");
    const script = powershellFolderScript("Pick one", "C:\\");
    const shim = /@'\r?\n([\s\S]*?)\r?\n'@/.exec(script)?.[1];
    assert.ok(shim, "no C# shim in the script");
    const b64 = Buffer.from(script, "utf8").toString("base64");
    const check = [
      "$ErrorActionPreference='Stop'",
      `$s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}'))`,
      "$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$errs)",
      "if ($errs.Count) { throw ($errs | Out-String) }",
      "Add-Type -TypeDefinition @'",
      shim,
      "'@",
      "[Console]::Out.Write([HushFolderPicker].GetMethod('Pick').Name)",
    ].join("\r\n");
    const ps = powershellPath();
    assert.ok(ps, "no Windows PowerShell in System32");
    const r = spawnSync(ps, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(check, "utf16le").toString("base64")], { encoding: "utf8" });
    assert.equal(r.stdout.trim(), "Pick", r.stderr);
  });
});

test("a folder is shown in the system's file manager by a fixed path, never one found on PATH", async () => {
  const { fileManagerCommand } = await import("../src/platform.ts");
  const all = () => true;
  assert.deepEqual(fileManagerCommand("/Users/me/code", "darwin", all), { cmd: "/usr/bin/open", args: ["-R", "/Users/me/code"] });
  assert.deepEqual(fileManagerCommand("C:\\code", "win32", all), { cmd: "C:\\Windows\\explorer.exe", args: ["C:\\code"] });
  assert.deepEqual(fileManagerCommand("/home/me/code", "linux", all), { cmd: "/usr/bin/xdg-open", args: ["/home/me/code"] });
  assert.deepEqual(fileManagerCommand("/home/me/code", "linux", (p) => p === "/usr/local/bin/xdg-open"), { cmd: "/usr/local/bin/xdg-open", args: ["/home/me/code"] });
  assert.equal(fileManagerCommand("/home/me/code", "linux", () => false), null);
});
