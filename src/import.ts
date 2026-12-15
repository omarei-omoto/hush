/**
 * Getting secrets in, from wherever they already are.
 *
 * This reads *shapes*, not APIs. Every provider worth importing from can
 * already export, so hush reads the export rather than learning fifteen vendor
 * APIs, holding fifteen tokens, and taking fifteen dependencies:
 *
 *     doppler secrets download --format json --no-file | hush import - --as Prod
 *     aws secretsmanager get-secret-value --secret-id x --query SecretString \
 *       --output text | hush import - --as Prod
 *     op item get "Stripe" --format json | hush import - --format 1password --as Work
 *     infisical export --format json | hush import - --format infisical --as Prod
 *     bws secret list | hush import - --format bitwarden --as Prod
 *     vault kv get -format=json secret/app | hush import - --format vault --as Prod
 */
import { parseEnvFile } from "./scan.ts";
import { ValidationError, isValidKeyName } from "./vault.ts";
import { parseJson } from "./json.ts";

export type ImportFormat = "dotenv" | "json" | "1password" | "infisical" | "bitwarden" | "vault" | "aws";

export const IMPORT_FORMATS: ImportFormat[] = [
  "dotenv",
  "json",
  "1password",
  "infisical",
  "bitwarden",
  "vault",
  "aws",
];

export interface Imported {
  values: Record<string, string>;
  /** Worth saying out loud: fields skipped, names collided, shapes ignored. */
  notes: string[];
}

export interface ImportOptions {
  /** Key name to use when importing a single plain-string AWS secret (`--key NAME`). */
  key?: string;
}

/**
 * A label from another tool, turned into a variable name.
 */
export function normalizeKey(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_|_$/g, "");
  if (!cleaned) return null;
  const name = /^[0-9]/.test(cleaned) ? `_${cleaned}` : cleaned;
  return isValidKeyName(name) ? name : null;
}

/** Add a value, noting a collision rather than silently losing one. */
function put(out: Imported, key: string, value: string, where: string): void {
  if (key in out.values) out.notes.push(`${key} appears more than once in ${where}; the later value wins`);
  out.values[key] = value;
}

function collectFlatObject(obj: Record<string, unknown>, where: string): Imported {
  const out: Imported = { values: {}, notes: [] };
  for (const [rawKey, rawValue] of Object.entries(obj)) {
    const key = normalizeKey(rawKey);
    if (!key) {
      out.notes.push(`skipped ${JSON.stringify(rawKey)}: not usable as a variable name`);
      continue;
    }
    if (typeof rawValue === "string") {
      put(out, key, rawValue, where);
    } else if (typeof rawValue === "number" || typeof rawValue === "boolean") {
      put(out, key, String(rawValue), where);
    } else {
      out.notes.push(`skipped ${key}: its value is ${rawValue === null ? "null" : typeof rawValue}, not a string`);
    }
  }
  return out;
}

/** Strings, numbers and booleans become values; anything nested is reported. */
function fromJson(text: string, where: string, opts?: ImportOptions): Imported {
  let data: unknown;
  try {
    data = parseJson(text);
  } catch (e) {
    throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
  }

  // AWS Secrets Manager `{"SecretString": "{\"A\":\"1\"}"}` unwrap.
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const obj = data as Record<string, unknown>;
    const wrapped = ["SecretString", "secret", "Secret"].filter((k) => typeof obj[k] === "string");
    if (Object.keys(obj).length === 1 && wrapped.length === 1) {
      const inner = obj[wrapped[0]] as string;
      if (inner.trim().startsWith("{")) return fromJson(inner, where, opts);
      if (opts?.key) {
        const k = normalizeKey(opts.key);
        if (!k) throw new ValidationError(`Invalid --key "${opts.key}".`);
        return { values: { [k]: inner }, notes: [] };
      }
    }
  }

  if (Array.isArray(data)) {
    throw new ValidationError(
      `${where} is a JSON array. hush import expects an object of name to value; ` +
        `for 1Password, Infisical, or Bitwarden exports pass --format 1password|infisical|bitwarden.`,
    );
  }
  if (!data || typeof data !== "object") {
    throw new ValidationError(`${where} is JSON but not an object of name to value.`);
  }

  return collectFlatObject(data as Record<string, unknown>, where);
}

/** `op item get --format json`, one item or a list of them. */
function from1Password(text: string, where: string): Imported {
  let data: unknown;
  try {
    data = parseJson(text);
  } catch (e) {
    throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
  }
  const items = Array.isArray(data) ? data : [data];
  const out: Imported = { values: {}, notes: [] };

  let fields = 0;
  let skippedFields = 0;
  for (const item of items) {
    const record = (item ?? {}) as { title?: unknown; fields?: unknown };
    if (!Array.isArray(record.fields)) {
      out.notes.push(`skipped an item with no fields array${typeof record.title === "string" ? ` (${record.title})` : ""}`);
      continue;
    }
    for (const field of record.fields as unknown[]) {
      const f = (field ?? {}) as { label?: unknown; id?: unknown; value?: unknown };
      const label =
        typeof f.label === "string" && f.label ? f.label : typeof f.id === "string" && f.id ? f.id : null;
      if (!label || typeof f.value !== "string" || f.value === "") {
        skippedFields++;
        continue;
      }
      const key = normalizeKey(label);
      if (!key) {
        out.notes.push(`skipped field ${JSON.stringify(label)}: not usable as a variable name`);
        continue;
      }
      put(out, key, f.value, where);
      fields++;
    }
  }
  if (!fields) {
    throw new ValidationError(
      `No string fields found in ${where}. Is this the output of \`op item get <item> --format json\`?`,
    );
  }
  if (skippedFields) out.notes.push(`skipped ${skippedFields} field(s) with no usable string value`);
  return out;
}

/**
 * `infisical export --format json` (#3).
 * Accepts `[{ key, value }]`, `[{ secretKey, secretValue }]`, `{ secrets: [...] }`, or a flat object.
 */
function fromInfisical(text: string, where: string): Imported {
  let data: unknown;
  try {
    data = parseJson(text);
  } catch (e) {
    throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
  }
  const list = Array.isArray(data)
    ? data
    : data && typeof data === "object" && Array.isArray((data as { secrets?: unknown }).secrets)
      ? ((data as { secrets: unknown[] }).secrets)
      : null;
  if (!list) {
    if (data && typeof data === "object") return collectFlatObject(data as Record<string, unknown>, where);
    throw new ValidationError(`${where} does not look like an Infisical JSON export.`);
  }
  const out: Imported = { values: {}, notes: [] };
  let count = 0;
  for (const row of list) {
    const r = (row ?? {}) as Record<string, unknown>;
    const rawKey = typeof r.secretKey === "string" ? r.secretKey : typeof r.key === "string" ? r.key : null;
    const rawVal = typeof r.secretValue === "string" ? r.secretValue : typeof r.value === "string" ? r.value : null;
    if (!rawKey || rawVal === null) {
      out.notes.push("skipped an entry missing key/value");
      continue;
    }
    const key = normalizeKey(rawKey);
    if (!key) {
      out.notes.push(`skipped ${JSON.stringify(rawKey)}: not usable as a variable name`);
      continue;
    }
    put(out, key, rawVal, where);
    count++;
  }
  if (!count) throw new ValidationError(`No secrets found in Infisical export ${where}.`);
  return out;
}

/**
 * `bws secret list` / Bitwarden Secrets Manager JSON export (#4).
 * Accepts `[{ key, value }]`, `{ data: [{ key, value }] }`, or Bitwarden CLI vault export `{ items: [...] }`.
 */
function fromBitwarden(text: string, where: string): Imported {
  let data: unknown;
  try {
    data = parseJson(text);
  } catch (e) {
    throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
  }
  const arr = Array.isArray(data)
    ? data
    : data && typeof data === "object" && Array.isArray((data as { data?: unknown }).data)
      ? (data as { data: unknown[] }).data
      : data && typeof data === "object" && Array.isArray((data as { items?: unknown }).items)
        ? (data as { items: unknown[] }).items
        : null;
  if (!arr) throw new ValidationError(`${where} does not look like a Bitwarden Secrets Manager export.`);

  const out: Imported = { values: {}, notes: [] };
  let count = 0;
  for (const entry of arr) {
    const e = (entry ?? {}) as Record<string, unknown>;
    if (typeof e.key === "string" && typeof e.value === "string") {
      const k = normalizeKey(e.key);
      if (!k) {
        out.notes.push(`skipped ${JSON.stringify(e.key)}: not usable as a variable name`);
        continue;
      }
      put(out, k, e.value, where);
      count++;
      continue;
    }
    // Bitwarden Password Manager custom fields fallback (`fields: [{ name, value }]`)
    if (Array.isArray(e.fields)) {
      for (const f of e.fields as Record<string, unknown>[]) {
        if (typeof f?.name === "string" && typeof f.value === "string" && f.value !== "") {
          const k = normalizeKey(f.name);
          if (k) {
            put(out, k, f.value, where);
            count++;
          }
        }
      }
    }
  }
  if (!count) throw new ValidationError(`No secrets found in Bitwarden export ${where}.`);
  return out;
}

/**
 * `vault kv get -format=json <path>` (HashiCorp Vault KV v1 & KV v2) (#5).
 */
function fromVault(text: string, where: string): Imported {
  let data: unknown;
  try {
    data = parseJson(text);
  } catch (e) {
    throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new ValidationError(`${where} does not look like a HashiCorp Vault JSON export.`);
  }
  const root = data as Record<string, unknown>;
  const lvl1 = root.data && typeof root.data === "object" && !Array.isArray(root.data)
    ? (root.data as Record<string, unknown>)
    : root;
  // KV v2 nests values under `.data.data` alongside `.data.metadata`.
  const payload =
    lvl1.data && typeof lvl1.data === "object" && !Array.isArray(lvl1.data)
      ? (lvl1.data as Record<string, unknown>)
      : lvl1;
  const out = collectFlatObject(payload, where);
  if (!Object.keys(out.values).length) {
    throw new ValidationError(`No key/value secrets found in HashiCorp Vault export ${where}.`);
  }
  return out;
}

/**
 * `aws secretsmanager get-secret-value` JSON output or raw SecretString (#6).
 * Handles both JSON key/value objects and single-string secrets with `--key NAME`.
 */
function fromAws(text: string, where: string, opts?: ImportOptions): Imported {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    let data: unknown;
    try {
      data = parseJson(trimmed);
    } catch (e) {
      throw new ValidationError(`${where} is not valid JSON (${(e as Error).message}).`);
    }
    if (data && typeof data === "object" && !Array.isArray(data)) {
      const obj = data as Record<string, unknown>;
      if (typeof obj.SecretString === "string") {
        const inner = obj.SecretString.trim();
        if (inner.startsWith("{")) return fromJson(inner, where, opts);
        const keyName = opts?.key ?? (typeof obj.Name === "string" ? obj.Name.split("/").pop() : undefined);
        const norm = keyName ? normalizeKey(keyName) : null;
        if (!norm) {
          throw new ValidationError(
            `${where} holds a single plain-string AWS SecretString. Pass --key <NAME> to name the variable.`,
          );
        }
        return { values: { [norm]: obj.SecretString }, notes: [] };
      }
      return collectFlatObject(obj, where);
    }
  }
  // Plain non-JSON SecretString piped from `--query SecretString --output text`
  if (!opts?.key) {
    throw new ValidationError(
      `${where} is a single plain-string AWS secret, not a JSON object. Pass --key <NAME> to name it.`,
    );
  }
  const key = normalizeKey(opts.key);
  if (!key) throw new ValidationError(`Invalid --key "${opts.key}".`);
  return { values: { [key]: text.replace(/\r?\n$/, "") }, notes: [] };
}

/**
 * Auto-detect an export format when `--format` is omitted.
 * Falls back to `"dotenv"` for anything that isn't a JSON object/array.
 */
export function detectImportFormat(text: string): ImportFormat {
  const trimmed = text.trimStart();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return "dotenv";
  let data: unknown;
  try {
    data = parseJson(trimmed);
  } catch {
    return "dotenv";
  }
  if (Array.isArray(data)) {
    const first = data[0] as Record<string, unknown> | undefined;
    if (first && typeof first === "object") {
      if (Array.isArray(first.fields)) return "1password";
      if ("secretKey" in first && "secretValue" in first) return "infisical";
      if ("key" in first && "value" in first) return "bitwarden";
    }
    return "json";
  }
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    if (typeof obj.SecretString === "string") return "aws";
    if (Array.isArray(obj.fields)) return "1password";
    if (Array.isArray(obj.secrets)) return "infisical";
    if (
      obj.data &&
      typeof obj.data === "object" &&
      !Array.isArray(obj.data) &&
      ("data" in (obj.data as Record<string, unknown>) || typeof obj.request_id === "string")
    ) {
      return "vault";
    }
    if (Array.isArray(obj.data) && obj.data[0] && typeof (obj.data[0] as Record<string, unknown>).key === "string") {
      return "bitwarden";
    }
    return "json";
  }
  return "dotenv";
}

export function parseImport(text: string, format: ImportFormat, where: string, opts?: ImportOptions): Imported {
  if (!text.trim()) throw new ValidationError(`${where} is empty.`);
  switch (format) {
    case "dotenv": {
      const notes: string[] = [];
      const values = parseEnvFile(text, (name) =>
        notes.push(`${name} appears more than once in ${where}; the later value wins`),
      );
      return { values, notes };
    }
    case "json":
      return fromJson(text, where, opts);
    case "1password":
      return from1Password(text, where);
    case "infisical":
      return fromInfisical(text, where);
    case "bitwarden":
      return fromBitwarden(text, where);
    case "vault":
      return fromVault(text, where);
    case "aws":
      return fromAws(text, where, opts);
  }
}
