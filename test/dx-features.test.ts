/**
 * Phase 6 tests:
 *  - Declarative boolean flag parsing, per-command --help, typo suggestions & #15 shell completions
 *  - Beyond-Varlock DX: hush schema init|check, hush diff / diff-driver, hush git-hook,
 *    hush rotate-secret, hush status, single-spawn hush hook-env & fixed hush hook
 *  - Importers #3-#6 (infisical, bitwarden, vault, aws) + auto-JSON detection
 *  - #9 expanded provider rotation URLs
 */
import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "../src/cli/args.ts";
import { booleanFlagsFor, generateCompletion, renderCommandHelp, suggestCommand } from "../src/cli/spec.ts";
import { detectImportFormat, parseImport } from "../src/import.ts";
import { rotationUrl } from "../src/services.ts";
import { inferSchemaDirectives, renderStarterSchema } from "../src/commands/schema.ts";
import { diffVaultFiles, formatVaultForDiff } from "../src/commands/diff.ts";
import { checkStagedFiles, isPlaintextEnvFile } from "../src/commands/git-hook.ts";
import { generateIdentity } from "../src/crypto.ts";
import { Vault } from "../src/vault.ts";
import { parseSchema } from "../src/schema.ts";
import { ensureHelper } from "../src/biometry.ts";

const CLI = join(process.cwd(), "src", "cli.ts");

function runCli(args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv; input?: string }) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd: opts.cwd,
    env: opts.env,
    input: opts.input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

let tmp: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), "hush-dx-"));
  env = {
    ...process.env,
    HUSH_HOME: join(tmp, "hush-home"),
    HUSH_NO_KEYCHAIN: "1",
    HUSH_NO_NUDGE: "1",
    HUSH_BIOMETRY: "off",
    HUSH_NO_DIALOG: "1",
    NO_COLOR: "1",
  };
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe("Declarative CLI flags, help, typos & completions (#15)", () => {
  test("boolean flags never swallow positional arguments while command-specific value flags still consume them", () => {
    const pushArgs = parseArgs(["--again", "STRIPE_KEY", "OPENAI_API_KEY"], booleanFlagsFor("push"));
    assert.equal(pushArgs.flags.again, true);
    assert.deepEqual(pushArgs._, ["STRIPE_KEY", "OPENAI_API_KEY"]);

    const initArgs = parseArgs(["--global", "personal"], booleanFlagsFor("init"));
    assert.equal(initArgs.flags.global, true);
    assert.deepEqual(initArgs._, ["personal"]);

    const getArgs = parseArgs(["--copy", "API_KEY"], booleanFlagsFor("get"));
    assert.equal(getArgs.flags.copy, true);
    assert.deepEqual(getArgs._, ["API_KEY"]);

    // Command-specific override: `hush secure --biometry` is boolean,
    // whereas `hush approvals listen --biometry required` takes a value!
    const secArgs = parseArgs(["--biometry", "extra"], booleanFlagsFor("secure"));
    assert.equal(secArgs.flags.biometry, true);
    assert.deepEqual(secArgs._, ["extra"]);

    const appArgs = parseArgs(["listen", "--biometry", "required"], booleanFlagsFor("approvals"));
    assert.equal(appArgs.flags.biometry, "required");
    assert.deepEqual(appArgs._, ["listen"]);
  });

  test("per-command --help, typo suggestions, and completions for all 5 shells", () => {
    assert.match(renderCommandHelp("push") ?? "", /hush push/);
    assert.equal(suggestCommand("stauts", ["status", "start", "scan"]), "status");
    assert.equal(suggestCommand("zzzzzzzzzz", ["status", "start"]), null);

    for (const sh of ["zsh", "bash", "fish", "pwsh", "nu"] as const) {
      const script = generateCompletion(sh);
      assert.match(script, /rotate-secret/);
      assert.match(script, /completion/);
    }

    const helpRes = runCli(["push", "--help"], { cwd: tmp, env });
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, /--again/);

    const typoRes = runCli(["docotr"], { cwd: tmp, env });
    assert.notEqual(typoRes.status, 0);
    assert.match(typoRes.stderr, /Did you mean `hush doctor`/);

    const compRes = runCli(["completion", "zsh"], { cwd: tmp, env });
    assert.equal(compRes.status, 0);
    assert.match(compRes.stdout, /#compdef hush/);
  });
});

describe("Importers (#3-#6) & provider rotation links (#9)", () => {
  test("parses Infisical, Bitwarden, HashiCorp Vault (KV v1/v2), and AWS exports + auto-detects JSON", () => {
    const infisicalRaw = JSON.stringify([
      { secretKey: "STRIPE_SECRET_KEY", secretValue: "sk_live_1234567890" },
      { secretKey: "APP_PORT", secretValue: "3000" },
    ]);
    assert.equal(detectImportFormat(infisicalRaw), "infisical");
    assert.deepEqual(parseImport(infisicalRaw, "infisical", "stdin").values, {
      STRIPE_SECRET_KEY: "sk_live_1234567890",
      APP_PORT: "3000",
    });

    const bwsRaw = JSON.stringify([
      { id: "1", key: "DB_PASS", value: "s3cr3t!" },
      { id: "2", key: "API_HOST", value: "https://api.example.com" },
    ]);
    assert.equal(detectImportFormat(bwsRaw), "bitwarden");
    assert.deepEqual(parseImport(bwsRaw, "bitwarden", "stdin").values, {
      DB_PASS: "s3cr3t!",
      API_HOST: "https://api.example.com",
    });

    const vaultKv2 = JSON.stringify({
      request_id: "abc",
      data: {
        data: { OPENAI_API_KEY: "sk-proj-abc", DEBUG: false },
        metadata: { version: 3 },
      },
    });
    assert.equal(detectImportFormat(vaultKv2), "vault");
    assert.deepEqual(parseImport(vaultKv2, "vault", "stdin").values, {
      OPENAI_API_KEY: "sk-proj-abc",
      DEBUG: "false",
    });

    const awsJson = JSON.stringify({ Name: "prod/app", SecretString: '{"REDIS_URL":"redis://localhost"}' });
    assert.equal(detectImportFormat(awsJson), "aws");
    assert.deepEqual(parseImport(awsJson, "aws", "stdin").values, { REDIS_URL: "redis://localhost" });

    const awsPlain = "my-raw-aws-token";
    assert.throws(() => parseImport(awsPlain, "aws", "stdin"), /--key/);
    assert.deepEqual(parseImport(awsPlain, "aws", "stdin", { key: "MY_AWS_TOKEN" }).values, {
      MY_AWS_TOKEN: "my-raw-aws-token",
    });

    // Doppler generic JSON auto-detects without needing --format json
    const doppler = JSON.stringify({ RESEND_API_KEY: "re_1234567890" });
    assert.equal(detectImportFormat(doppler), "json");
  });

  test("expanded provider catalog returns rotation URLs for new providers", () => {
    assert.equal(new URL(rotationUrl("POSTMARK_SERVER_TOKEN")!).hostname, "account.postmarkapp.com");
    assert.equal(new URL(rotationUrl("SENTRY_AUTH_TOKEN")!).hostname, "sentry.io");
    assert.equal(new URL(rotationUrl("NEON_API_KEY")!).hostname, "console.neon.tech");
    assert.equal(new URL(rotationUrl("FLY_API_TOKEN")!).hostname, "fly.io");
    assert.equal(new URL(rotationUrl("CLERK_SECRET_KEY")!).hostname, "dashboard.clerk.com");
    assert.equal(new URL(rotationUrl("NPM_TOKEN")!).hostname, "www.npmjs.com");
  });

  test("biometry ensureHelper gives helpful Linux passkey guidance", () => {
    const saved = process.env.HUSH_BIOMETRY;
    delete process.env.HUSH_BIOMETRY;
    try {
      const r = ensureHelper("linux");
      assert.equal(r.ok, false);
      assert.match(r.reason ?? "", /hush approvals pair --phone/);
    } finally {
      if (saved === undefined) delete process.env.HUSH_BIOMETRY;
      else process.env.HUSH_BIOMETRY = saved;
    }
  });
});

describe("Beyond-Varlock DX workflows", () => {
  test("schema init infers types from code + vault without decrypting and produces valid .env.schema", () => {
    assert.match(inferSchemaDirectives("STRIPE_SECRET_KEY"), /startsWith=sk_/);
    assert.match(inferSchemaDirectives("API_URL"), /@type=url/);
    assert.match(inferSchemaDirectives("PORT"), /@type=port/);
    const rendered = renderStarterSchema(["STRIPE_SECRET_KEY", "API_URL", "PORT", "NODE_ENV"]);
    const rules = parseSchema(rendered, ".env.schema");
    assert.equal(rules.length, 4);

    const proj = join(tmp, "proj-schema");
    mkdirSync(proj, { recursive: true });
    writeFileSync(join(proj, "index.ts"), 'const k = process.env.OPENAI_API_KEY; const u = process.env.WEBHOOK_URL;\n');
    const initRes = runCli(["schema", "init"], { cwd: proj, env });
    assert.equal(initRes.status, 0, initRes.stderr);
    const schemaText = readFileSync(join(proj, ".env.schema"), "utf8");
    assert.match(schemaText, /OPENAI_API_KEY=/);
    assert.match(schemaText, /WEBHOOK_URL=/);
    const checkRes = runCli(["schema", "check"], { cwd: proj, env });
    assert.equal(checkRes.status, 0, checkRes.stderr);
  });

  test("vault diff & textconv never emit secret values and accurately summarize structural changes", () => {
    const id = generateIdentity();
    const other = generateIdentity();
    const vPath = join(tmp, ".hush", "vault.json");
    const v = Vault.create(vPath, "demo", { name: "alice", pub: id.pub, priv: id.priv });
    v.set(id, "default", "SECRET_TOKEN", "SUPER_SECRET_VALUE_99999");
    v.save();
    const beforeRaw = readFileSync(vPath, "utf8");
    const beforeObj = JSON.parse(beforeRaw);

    const rendered = formatVaultForDiff(beforeRaw);
    assert.match(rendered, /SECRET_TOKEN/);
    assert.ok(!rendered.includes("SUPER_SECRET_VALUE_99999"), "diff driver must never print plaintext values");

    v.addRecipient(id, "bob", `hush_pk_${other.pub.toString("base64url")}`, "member");
    v.set(id, "default", "NEW_KEY", "val2");
    v.describeEnv("default", { onlyIn: ["~/code/demo"] }, id);
    v.save();
    const afterObj = JSON.parse(readFileSync(vPath, "utf8"));

    const d = diffVaultFiles(beforeObj, afterObj);
    assert.equal(d.membersAdded.length, 1);
    assert.deepEqual(d.keysAdded, ["default/NEW_KEY"]);
    assert.equal(d.rulesChanged.length, 1);
  });

  test("git-hook check blocks staged plaintext .env, conflicted vaults, and invalid schemas", () => {
    assert.equal(isPlaintextEnvFile(".env"), true);
    assert.equal(isPlaintextEnvFile("apps/web/.env.production"), true);
    assert.equal(isPlaintextEnvFile(".env.example"), false);
    assert.equal(isPlaintextEnvFile(".env.schema"), false);

    const problems = checkStagedFiles(
      [".env.local", ".env.example", ".hush/vault.json", ".env.schema"],
      (f) => {
        if (f === ".hush/vault.json") return "<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> main\n";
        if (f === ".env.schema") return "# @type=bogus\nFOO=\n";
        return "";
      },
    );
    assert.equal(problems.length, 3);
    assert.ok(problems.some((p) => p.file === ".env.local"));
    assert.ok(problems.some((p) => p.file === ".hush/vault.json" && /conflict/.test(p.reason)));
    assert.ok(problems.some((p) => p.file === ".env.schema"));
  });

  test("rotate-secret, status, and single-spawn hook / hook-env work end-to-end via CLI", () => {
    const proj = join(tmp, "proj-e2e");
    mkdirSync(proj, { recursive: true });
    assert.equal(runCli(["id", "--create"], { cwd: proj, env }).status, 0);
    assert.equal(runCli(["init", "e2e"], { cwd: proj, env }).status, 0);
    assert.equal(runCli(["add", "SENTRY_AUTH_TOKEN=old_token_value"], { cwd: proj, env }).status, 0);

    // rotate-secret updates value via hidden stdin and prints provider rotation URL
    const rot = runCli(["rotate-secret", "SENTRY_AUTH_TOKEN", "--no-push"], {
      cwd: proj,
      env,
      input: "new_rotated_token_value\n",
    });
    assert.equal(rot.status, 0, rot.stderr);
    assert.match(rot.stdout + rot.stderr, /Generate a replacement at:/);
    assert.match(rot.stdout + rot.stderr, /updated SENTRY_AUTH_TOKEN/);

    // status --json returns structured summary
    const st = runCli(["status", "--json"], { cwd: proj, env });
    assert.equal(st.status, 0, st.stderr);
    const parsedStatus = JSON.parse(st.stdout);
    assert.equal(parsedStatus.vault.name, "e2e");

    // hook rejects unknown shells, generates single-spawn scripts, and hook-env exports + caches
    assert.notEqual(runCli(["hook", "csh"], { cwd: proj, env }).status, 0);
    const fishHook = runCli(["hook", "fish"], { cwd: proj, env });
    assert.equal(fishHook.status, 0);
    assert.match(fishHook.stdout, /hush hook-env fish/);
    assert.match(fishHook.stdout.trimEnd(), /_hush_hook$/);

    const bashHook = runCli(["hook", "bash"], { cwd: proj, env });
    assert.equal(bashHook.status, 0);
    assert.match(bashHook.stdout, /declare -p PROMPT_COMMAND/);

    const hookEnv1 = runCli(["hook-env", "zsh"], { cwd: proj, env });
    assert.equal(hookEnv1.status, 0, hookEnv1.stderr);
    assert.match(hookEnv1.stdout, /SENTRY_AUTH_TOKEN='new_rotated_token_value'/);
    const dirMatch = /HUSH_LOADED_DIR='([^']+)'/.exec(hookEnv1.stdout);
    assert.ok(dirMatch, "hook-env should emit HUSH_LOADED_DIR");

    const hookEnv2 = runCli(["hook-env", "zsh"], {
      cwd: proj,
      env: { ...env, HUSH_LOADED_DIR: dirMatch[1] },
    });
    assert.equal(hookEnv2.status, 0);
    assert.equal(hookEnv2.stdout.trim(), "# unchanged");
  });
});
