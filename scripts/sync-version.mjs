#!/usr/bin/env node
/**
 * Run by `npm version` (package.json "version" script): carry package.json's
 * new version into every other place that states it — src/version.ts (what
 * `hush --version` prints), server.json (the MCP registry listing), and
 * android/app/build.gradle.kts (versionName + monotonic versionCode for
 * GitHub Releases & F-Droid). The release workflow refuses a tag that disagrees.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

const versionTs = join(root, "src", "version.ts");
writeFileSync(versionTs, readFileSync(versionTs, "utf8").replace(/VERSION = "[^"]+"/, `VERSION = "${version}"`));

const serverJson = join(root, "server.json");
const server = JSON.parse(readFileSync(serverJson, "utf8"));
server.version = version;
for (const p of server.packages ?? []) if (p.registryType === "npm") p.version = version;
writeFileSync(serverJson, JSON.stringify(server, null, 2) + "\n");

const gradlePath = join(root, "android", "app", "build.gradle.kts");
if (existsSync(gradlePath)) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (m) {
    const versionCode = Number(m[1]) * 10000 + Number(m[2]) * 100 + Number(m[3]);
    let gradle = readFileSync(gradlePath, "utf8");
    gradle = gradle.replace(/versionCode\s*=\s*\d+/, `versionCode = ${versionCode}`);
    gradle = gradle.replace(/versionName\s*=\s*"[^"]+"/, `versionName = "${version}"`);
    writeFileSync(gradlePath, gradle);
  }
}

process.stdout.write(`version ${version} → src/version.ts, server.json, android/app/build.gradle.kts\n`);
