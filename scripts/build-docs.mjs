#!/usr/bin/env node
/**
 * The docs site at tryhush.dev: the README and docs/ as a Starlight site
 * (website/). This script writes what Starlight builds from; Starlight does
 * the rest — search, a copy button on every code block, the sidebar, dark mode.
 *
 *   node scripts/build-docs.mjs [--site https://tryhush.dev/] [--branch beta]
 *   cd website && npm run build      # this, then astro build, then the link check
 *
 * The Markdown stays where it is and reads the same on GitHub. Each file
 * becomes a page at a short address — docs/guide/sets.md is /guide/sets/,
 * SECURITY.md is /security/, the README is /overview/ (the home page is
 * website/src/pages/index.astro) — its first heading becomes the page title, links
 * between files become links between pages, GitHub's [!NOTE] alerts become
 * Starlight asides, and a link to anything that is not a page (a test file,
 * the LICENSE) goes to the file on GitHub. Code is never touched.
 *
 * Only files git would commit are published: tracked ones, and new ones that
 * are not ignored. An ignored or excluded file never reaches the site. That is
 * how a private working note stays private even when it sits in docs/.
 *
 * Everything written here is generated and ignored by git (website/.gitignore).
 */
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const REPO = "https://github.com/omarei-omoto/hush";
const ROOT_PAGES = ["README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "RELEASING.md", "RESEARCH.md", "CODE_OF_CONDUCT.md"];

/** The Markdown files that become pages: what git would commit, under docs/, plus the root documents. */
export function pageSources(dir = root) {
  const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], { cwd: dir, encoding: "utf8" })
    .split("\0")
    .filter(Boolean);
  return files
    .filter((f) => (ROOT_PAGES.includes(f) || (f.startsWith("docs/") && f.endsWith(".md"))) && existsSync(join(dir, f)))
    .sort();
}

/**
 * A page's address, without slashes: README.md is "overview" (the home page
 * is the site's own, website/src/pages/index.astro), docs/guide/README.md is "guide", docs/guide/sets.md is "guide/sets", and
 * docs/RED-TEAM.md and CODE_OF_CONDUCT.md are "red-team" and "code-of-conduct".
 */
export function slugOf(src) {
  if (src === "README.md") return "overview";
  const kebab = (s) => s.toLowerCase().replace(/_/g, "-");
  if (src.startsWith("docs/guide/")) {
    const name = src.slice("docs/guide/".length, -".md".length);
    return name === "README" ? "guide" : `guide/${kebab(name)}`;
  }
  return kebab(posix.basename(src, ".md"));
}

export const urlOf = (slug) => (slug ? `/${slug}/` : "/");
const fileOf = (slug) => (slug === "guide" ? "guide/index.md" : `${slug}.md`);

/** A heading's text without its Markdown: what a title or a sidebar label shows. */
const plain = (s) =>
  s
    .replace(/<[^>]+>/g, "")
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[`*]/g, "")
    .replace(/(^|[\s(])_([^_\n]+)_(?=[\s.,;:!?)]|$)/g, "$1$2")
    .trim();

const FENCE = /^\s*(`{3,}|~{3,})/;

/** Calls `fn` on each run of lines outside fenced code, so code is never rewritten. */
function outsideCode(lines, fn) {
  const out = [];
  let prose = [];
  let fence = null;
  const flush = () => {
    if (prose.length) out.push(...fn(prose));
    prose = [];
  };
  for (const line of lines) {
    const m = FENCE.exec(line);
    if (fence) {
      out.push(line);
      if (m && m[1][0] === fence[0] && m[1].length >= fence.length && line.trim() === m[1]) fence = null;
    } else if (m) {
      flush();
      out.push(line);
      fence = m[1];
    } else prose.push(line);
  }
  flush();
  return out;
}

/** GitHub's alerts as Starlight asides, which have no direct equivalent of IMPORTANT. */
const ASIDES = { NOTE: ["note", "Note"], TIP: ["tip", "Tip"], IMPORTANT: ["note", "Important"], WARNING: ["caution", "Warning"], CAUTION: ["danger", "Caution"] };

function asides(lines) {
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$/.exec(lines[i]);
    if (!m) {
      out.push(lines[i]);
      continue;
    }
    const [type, label] = ASIDES[m[1]];
    out.push(`:::${type}[${label}]`);
    while (i + 1 < lines.length && lines[i + 1].startsWith(">")) out.push(lines[++i].replace(/^> ?/, ""));
    out.push(":::");
  }
  return out;
}

/** Rewrites link targets in prose: Markdown links and images, and href/src in raw HTML — never inside `code`. */
function rewriteLinks(lines, link) {
  const rewrite = (text) =>
    text
      .replace(/\]\(\s*(<[^>]*>|[^)\s]+)(\s+"[^"]*")?\s*\)/g, (_, href, title = "") => {
        const bare = href.startsWith("<") ? href.slice(1, -1) : href;
        return `](${link(bare)}${title})`;
      })
      .replace(/\b(href|src)="([^"]*)"/g, (_, attr, href) => `${attr}="${link(href)}"`);
  return lines.map((line) => {
    let out = "";
    let last = 0;
    for (const m of line.matchAll(/(`+)[\s\S]*?[^`]\1(?!`)/g)) {
      out += rewrite(line.slice(last, m.index)) + m[0];
      last = m.index + m[0].length;
    }
    return out + rewrite(line.slice(last));
  });
}

/** Hand-crafted high-CTR meta descriptions for primary landing and pillar pages. */
const PAGE_DESCRIPTIONS = {
  "README.md": "Envelope-encrypted team secrets your AI coding agent can use but never read: install hush, zero dependencies, post-quantum hush/v4, and MCP setup.",
  "docs/guide/README.md": "Complete hush documentation guide: setup, AI coding agents (MCP), post-quantum hush/v4 encryption, WebAuthn phone approvals, CI, and team workflows.",
  "docs/guide/comparisons.md": "Honest side-by-side comparison of hush vs Varlock, dotenvx, Mozilla SOPS, Doppler, Infisical, and 1Password CLI for teams and AI coding agents.",
  "docs/guide/ai-agent-secrets.md": "Stop Claude Code, Cursor, Codex, Gemini CLI, and MCP agents from reading plaintext .env files while letting them run commands, API calls, and deploys.",
  "docs/guide/post-quantum-and-passkeys.md": "Upgrade git-committed vaults to post-quantum hybrid hush/v4 (X-Wing ML-KEM-768 + X25519) and approve runs with iPhone Face ID or Android fingerprint.",
  "docs/guide/commands.md": "Complete CLI command reference for hush: daily commands, sets, team sharing, post-quantum security, WebAuthn phone approvals, schema, diff, and CI.",
  "docs/guide/setting-up.md": "Set up hush in minutes with `hush start` or your coding agent: create a keychain identity, encrypt .env files, connect MCP, and enable approvals.",
  "docs/guide/sending-keys-to-your-hosts.md": "Push secrets with `hush push` to Cloudflare, Vercel, Convex, Fly.io, Railway, Firebase, GitHub Actions, GitLab CI, GCP, and more over stdin only.",
  "docs/guide/sets.md": "Organize credentials into named sets in your project vault or personal library, layer sets in order, group them, and restrict sets to specific folders.",
  "docs/guide/keys-in-your-agents-configs.md": "Find plaintext API keys hardcoded in Claude Code, Cursor, Codex, Windsurf, Gemini CLI, VS Code, and Zed configs and wrap them through hush with --fix.",
  "docs/guide/several-keys-for-one-service.md": "Manage multiple accounts per service (personal, work, client) in hush with named sets and choose which set each project or command uses.",
  "SECURITY.md": "hush threat model, security guarantees, post-quantum hush/v4 X-Wing, WebAuthn UV=1 approvals, known trade-offs, and private vulnerability reporting.",
  "docs/SAFETY.md": "Practical security guide for using hush solo, with an AI coding agent, or across a team — and where software keys stop and hardware rung 5 begins.",
  "docs/TAILNET.md": "Run a hush MCP & lease broker on your Tailscale tailnet with WireGuard whois identity, per-user approvals, and automatic /approve phone passkeys.",
  "docs/BIOMETRY.md": "Biometric and hardware-backed unlock in hush: macOS Touch ID, Secure Enclave (CryptoKit), Windows Hello, WebAuthn phone passkeys, and age hardware plugins.",
  "docs/ARCHITECTURE.md": "Inside hush's zero-dependency architecture: envelope encryption, X-Wing post-quantum wraps, signed headers, redaction, MCP server, and broker design.",
};

/** Extract a clean, unique 120-160 char meta description from the first prose paragraph. */
export function extractDescription(md, src, fallbackTitle) {
  if (PAGE_DESCRIPTIONS[src]) return PAGE_DESCRIPTIONS[src];
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  let fence = null;
  let para = [];
  const flush = () => {
    const text = plain(para.join(" "))
      .replace(/^Short answer:\s*/i, "")
      .replace(/\s+/g, " ")
      .trim();
    para = [];
    return text;
  };
  for (const raw of lines) {
    const m = FENCE.exec(raw);
    if (m) {
      fence = fence ? null : m[1];
      continue;
    }
    if (fence) continue;
    const t = raw.trim();
    if (!t) {
      if (para.length) {
        const candidate = flush();
        if (candidate.length >= 40) return truncateDescription(candidate);
      }
      continue;
    }
    if (/^(#|<!--|<|\[!\[|\||> \[!|:::|---+$|\*\*\*+$)/.test(t)) {
      if (para.length) {
        const candidate = flush();
        if (candidate.length >= 40) return truncateDescription(candidate);
      }
      continue;
    }
    if (/^[-*+]\s/.test(t) && !para.length) continue;
    para.push(t.replace(/^>\s?/, ""));
  }
  if (para.length) {
    const candidate = flush();
    if (candidate.length >= 20) return truncateDescription(candidate);
  }
  return `${fallbackTitle} — hush documentation for zero-dependency, envelope-encrypted team and AI-agent secrets.`;
}

function truncateDescription(text, max = 158) {
  if (text.length <= max) return text;
  const cut = text.slice(0, max - 1);
  const space = cut.lastIndexOf(" ");
  return (space > 80 ? cut.slice(0, space) : cut).replace(/[.,;:\-–—]+$/, "") + "…";
}

/** The README's page: its header (banner, tagline, badges) is GitHub's, and it has no heading of its own. */
const OVERVIEW = {
  title: "Overview",
  description: PAGE_DESCRIPTIONS["README.md"],
};

/**
 * One page's Markdown as Starlight content: frontmatter, then the body with
 * its first heading lifted into the title and every link pointed at the site.
 */
export function convert(md, src, { published, branch = "main", dir = root }) {
  const here = posix.dirname(src);
  const link = (href) => {
    if (!href || /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//") || href.startsWith("#") || href.startsWith("/")) return href;
    const at = href.indexOf("#");
    const path = at === -1 ? href : href.slice(0, at);
    const hash = at === -1 ? "" : href.slice(at);
    const target = posix.normalize(posix.join(here, path));
    if (published.has(target)) return urlOf(slugOf(target)) + hash;
    if (published.has(posix.join(target, "README.md"))) return urlOf(slugOf(posix.join(target, "README.md"))) + hash;
    if (target.startsWith("assets/") && existsSync(join(dir, target))) return `/${target}${hash}`;
    // Not a page: the file (or folder) on GitHub, on the branch the site is built from.
    const kind = /\.[a-z0-9]+$/i.test(target) ? "blob" : "tree";
    return `${REPO}/${kind}/${branch}/${target === "." ? "" : target}${hash}`;
  };

  let lines = md.replace(/\r\n/g, "\n").split("\n");
  // The title: the first top-level heading outside code.
  let title = null;
  let fence = null;
  for (let i = 0; i < lines.length; i++) {
    const m = FENCE.exec(lines[i]);
    if (m) fence = fence ? null : m[1];
    if (fence || m) continue;
    const h = /^#\s+(.+?)\s*#*\s*$/.exec(lines[i]);
    if (h) {
      title = plain(h[1]);
      lines.splice(i, lines[i + 1]?.trim() === "" ? 2 : 1);
      break;
    }
  }
  const readme = src === "README.md";
  if (readme) {
    // Drop the GitHub header: leading HTML blocks, badge lines and blank lines.
    let i = 0;
    while (i < lines.length && (lines[i].trim() === "" || /^\s*<|^\[!\[/.test(lines[i]))) i++;
    lines = lines.slice(i);
  }
  lines = outsideCode(lines, (prose) => rewriteLinks(asides(prose), link));

  const resolvedTitle = title ?? posix.basename(src, ".md");
  const description = extractDescription(md, src, resolvedTitle);
  const front = readme
    ? { ...OVERVIEW, editUrl: `${REPO}/edit/${branch}/${src}` }
    : { title: resolvedTitle, editUrl: `${REPO}/edit/${branch}/${src}`, description };
  return { title: front.title, description: front.description, body: `---\n${yaml(front)}---\n\n${lines.join("\n").trim()}\n`, cleanMd: lines.join("\n").trim() };
}

/** Enough YAML for the frontmatter above: strings are JSON-quoted, which YAML reads as-is. */
function yaml(value, indent = "") {
  let out = "";
  for (const [k, v] of Object.entries(value)) {
    if (Array.isArray(v)) {
      out += `${indent}${k}:\n`;
      // Each item's first line starts "  - "; the rest line up under it.
      for (const item of v) out += `${indent}  - ` + yaml(item, `${indent}    `).slice(indent.length + 4);
    } else if (v && typeof v === "object") out += `${indent}${k}:\n${yaml(v, `${indent}  `)}`;
    else out += `${indent}${k}: ${JSON.stringify(v)}\n`;
  }
  return out;
}

/** The sidebar: the guide index's groups (docs/guide/README.md), then the project's own documents. */
export function sidebar(published, titles, dir = root) {
  const item = (src, label) => ({ label: /\.md$/.test(label) ? titles.get(src) ?? label : label, slug: slugOf(src) });
  const groups = [];
  const index = readFileSync(join(dir, "docs/guide/README.md"), "utf8");
  for (const m of index.matchAll(/^- \*\*(.+?)\*\* — (.+)$/gm)) {
    const items = [...m[2].matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)]
      .map(([, label, href]) => [posix.normalize(posix.join("docs/guide", href.split("#")[0])), plain(label)])
      .filter(([src]) => published.has(src))
      .map(([src, label]) => item(src, label));
    if (items.length) groups.push({ label: m[1], items });
  }
  const project = ["CONTRIBUTING.md", "CHANGELOG.md", "RELEASING.md", "CODE_OF_CONDUCT.md"].filter((s) => published.has(s));
  if (project.length) groups.push({ label: "Project", collapsed: true, items: project.map((s) => item(s, titles.get(s) ?? s)) });
  // The overview and the guide's own index open the first group.
  groups[0]?.items.unshift(...(published.has("README.md") ? [{ label: "Overview", slug: "overview" }] : []), { label: "The guide", slug: "guide" });
  return groups;
}

/**
 * Writes the site's content into a Starlight project: the pages, the
 * sidebar, the images the pages show, the favicon and the logos.
 */
export function buildContent(site, { dir = root, branch = "main", siteUrl = "https://tryhush.dev/", now = Date.now() } = {}) {
  const sources = pageSources(dir);
  const published = new Set(sources);
  const content = join(site, "src", "content", "docs");
  const pub = join(site, "public");
  rmSync(content, { recursive: true, force: true });
  rmSync(pub, { recursive: true, force: true });
  mkdirSync(pub, { recursive: true });

  const seen = new Map();
  const titles = new Map();
  const descriptions = new Map();
  const cleanBodies = new Map();
  const written = [];
  for (const src of sources) {
    const slug = slugOf(src);
    if (seen.has(slug)) throw new Error(`${seen.get(slug)} and ${src} would both be ${urlOf(slug)}`);
    seen.set(slug, src);
    const { title, description, body, cleanMd } = convert(readFileSync(join(dir, src), "utf8"), src, { published, branch, dir });
    titles.set(src, title);
    descriptions.set(src, description);
    cleanBodies.set(src, cleanMd);
    const file = join(content, fileOf(slug));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, body);
    written.push({ src, slug, file: fileOf(slug) });
  }
  const builtSidebar = sidebar(published, titles, dir);
  writeFileSync(join(site, "src", "sidebar.json"), JSON.stringify(builtSidebar, null, 2) + "\n");

  // Images the pages show (the demo GIF, the logos), at /assets/.
  if (existsSync(join(dir, "assets"))) cpSync(join(dir, "assets"), join(pub, "assets"), { recursive: true });
  const asset = (f) => (existsSync(join(dir, "assets", f)) ? readFileSync(join(dir, "assets", f), "utf8").trim() : null);
  const mark = asset("logo-mark.svg");
  if (mark) {
    writeFileSync(
      join(pub, "favicon.svg"),
      mark.replace('<path fill="currentColor"', '<rect x="-18.86" y="-47.43" width="194.86" height="194.86" rx="40" fill="#111"/><path fill="#F2F1ED"') + "\n",
    );
  }
  mkdirSync(join(site, "src", "assets"), { recursive: true });
  for (const f of ["logo-light.svg", "logo-dark.svg"]) if (asset(f)) cpSync(join(dir, "assets", f), join(site, "src", "assets", f));
  // security.txt (RFC 9116): where to report a vulnerability, for anyone who
  // looks for it on the site rather than in the repository. Expires a year
  // from each build, so a site that is still deployed is never stale.
  mkdirSync(join(pub, ".well-known"), { recursive: true });
  const expires = new Date(now + 365 * 86400e3).toISOString().replace(/\.\d+Z$/, "Z");
  writeFileSync(
    join(pub, ".well-known", "security.txt"),
    [
      `Contact: ${REPO}/security/advisories/new`,
      `Expires: ${expires}`,
      `Policy: ${siteUrl}security/`,
      `Canonical: ${siteUrl}.well-known/security.txt`,
      "Preferred-Languages: en",
      "",
    ].join("\n"),
  );
  // A custom domain needs a CNAME file at the root of what GitHub Pages serves.
  const host = new URL(siteUrl).host;
  if (!host.endsWith(".github.io")) writeFileSync(join(pub, "CNAME"), host + "\n");

  // robots.txt: explicitly welcome search & AI answer engines, keep /demo/ (noindex) out, point to sitemap.
  writeFileSync(
    join(pub, "robots.txt"),
    [
      "# tryhush.dev robots.txt",
      "# Search engines and AI answer engines are welcome to index all documentation.",
      `# LLM-friendly markdown index: ${siteUrl}llms.txt`,
      `# Full documentation corpus:  ${siteUrl}llms-full.txt`,
      "",
      "User-agent: *",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: OAI-SearchBot",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: ChatGPT-User",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: ClaudeBot",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: Claude-SearchBot",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: PerplexityBot",
      "Allow: /",
      "Disallow: /demo/",
      "",
      "User-agent: Google-Extended",
      "Allow: /",
      "Disallow: /demo/",
      "",
      `Sitemap: ${siteUrl}sitemap-index.xml`,
      "",
    ].join("\n"),
  );

  // llms.txt (https://llmstxt.org) + llms-full.txt for AI answer engines & coding agents.
  const pkgPath = join(dir, "package.json");
  const version = existsSync(pkgPath) ? JSON.parse(readFileSync(pkgPath, "utf8")).version : "0.14.0";
  const bySlug = new Map(written.map((w) => [w.slug, w.src]));
  const llmsLines = [
    "# hush",
    "",
    `> Envelope-encrypted, zero-dependency, git-committed team secrets manager (v${version}, MIT) built so AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, VS Code, Zed, Cline) can run commands, API requests, and deploys with your keys while never seeing plaintext values.`,
    "",
    "## Quick Facts",
    "",
    `- Website: ${siteUrl}`,
    `- Repository: ${REPO}`,
    "- npm package: `@omarei/hush` (`npm install -g @omarei/hush`)",
    "- Homebrew: `brew install omarei-omoto/tap/hush`",
    "- Standalone binary (macOS & Linux): `curl -fsSL https://raw.githubusercontent.com/omarei-omoto/hush/main/scripts/install.sh | sh`",
    "- License: MIT · Zero runtime dependencies · Platforms: macOS, Linux, Windows",
    "- Encryption: AES-256-GCM per value; `hush/v3` X25519 + Ed25519 signed headers; opt-in post-quantum `hush/v4` IETF X-Wing (`ML-KEM-768 + X25519`) with signed `onlyIn`/`project` folder rules",
    "- Human approvals: native dialogs, macOS Touch ID, Windows Hello, and zero-app WebAuthn passkeys (`UP=1, UV=1`) on iPhone Face ID, Android Fingerprint, or another Mac over Tailscale",
    "- Hardware non-extractable keys: macOS Secure Enclave (CryptoKit, no Apple Developer ID needed) and `age` hardware plugins (YubiKey, TPM)",
    "- Secret pushing: `hush push` sends secrets over stdin (never argv) to 14 hosting providers (Cloudflare Workers/Pages, Vercel, Convex, Fly.io, Railway, Firebase, GitHub Actions, GitLab CI, GCP Secret Manager, Koyeb, Fastly, Pulumi, SST)",
    `- Full markdown corpus for RAG / deep ingestion: ${siteUrl}llms-full.txt`,
    "",
  ];
  for (const group of builtSidebar) {
    llmsLines.push(`## ${group.label}`, "");
    for (const item of group.items) {
      const src = bySlug.get(item.slug);
      const desc = src ? descriptions.get(src) : "";
      const fullUrl = `${siteUrl}${item.slug}/`;
      llmsLines.push(`- [${item.label}](${fullUrl})${desc ? `: ${desc}` : ""}`);
    }
    llmsLines.push("");
  }
  writeFileSync(join(pub, "llms.txt"), llmsLines.join("\n"));

  const FULL_CORPUS_SOURCES = [
    "README.md",
    "docs/guide/comparisons.md",
    "docs/guide/ai-agent-secrets.md",
    "docs/guide/post-quantum-and-passkeys.md",
    "docs/guide/setting-up.md",
    "docs/guide/commands.md",
    "docs/guide/how-the-crypto-works.md",
    "docs/guide/sending-keys-to-your-hosts.md",
    "docs/guide/coming-from-another-tool.md",
    "docs/guide/ci.md",
    "docs/guide/relay-deploy.md",
    "SECURITY.md",
    "docs/SAFETY.md",
    "docs/TAILNET.md",
    "docs/BIOMETRY.md",
    "docs/ARCHITECTURE.md",
  ].filter((s) => published.has(s));

  const fullParts = [
    `# hush v${version} — Complete Documentation Corpus`,
    "",
    `Canonical index: ${siteUrl}llms.txt`,
    `Website: ${siteUrl}`,
    `GitHub: ${REPO}`,
    "",
  ];
  for (const src of FULL_CORPUS_SOURCES) {
    const slug = slugOf(src);
    fullParts.push(
      "---",
      "",
      `# ${titles.get(src) ?? src}`,
      `Source: ${siteUrl}${slug}/`,
      "",
      cleanBodies.get(src) ?? "",
      "",
    );
  }
  writeFileSync(join(pub, "llms-full.txt"), fullParts.join("\n"));

  return written;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const arg = (flag) => {
    const i = process.argv.indexOf(flag);
    return i === -1 ? undefined : process.argv[i + 1];
  };
  const siteUrl = (arg("--site") ?? "https://tryhush.dev/").replace(/\/?$/, "/");
  // The branch the pages are read from, so "Edit page" opens a page that
  // exists: the beta branch has pages main does not have yet.
  const branch =
    arg("--branch") ??
    process.env.GITHUB_REF_NAME ??
    (() => {
      try {
        return execFileSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: root, encoding: "utf8" }).trim() || "main";
      } catch {
        return "main";
      }
    })();
  const site = join(root, "website");
  const written = buildContent(site, { branch, siteUrl });
  process.stdout.write(`${written.length} pages → website/src/content/docs (${siteUrl}, edit links on ${branch})\n`);
}
