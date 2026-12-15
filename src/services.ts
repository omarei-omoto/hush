/**
 * Services and accounts.
 *
 * A vault holds more than one key for the same service: your personal fal
 * account, your company's fal account, a client's fal account. So a secret is
 * addressed by (service, account), and you choose the account per service when
 * you run something:
 *
 *     hush run --with fal:acme --with gemini:team -- ./build.sh
 *
 * Under the hood an account is just a scope name with a slash in it —
 * "fal/acme" — stored in the same map as plain environments ("default",
 * "prod"). That keeps one storage shape and one crypto path.
 */

/** Which env vars a service needs, so `hush add fal` knows what to prompt for. */
/**
 * `rotate` is where a person replaces the credential at the provider — the
 * page `hush exposed` and `hush team rm` point at. Checked to resolve on
 * 2026-09-30; a database URL has no such page (you change the password where
 * the database lives), so those have none.
 */
export const CATALOG: Record<string, { vars: string[]; label: string; rotate?: string; hosts?: string[] }> = {
  fal: { vars: ["FAL_KEY"], label: "fal.ai", rotate: "https://fal.ai/dashboard/keys", hosts: ["*.fal.run", "queue.fal.run", "rest.alpha.fal.ai"] },
  openai: { vars: ["OPENAI_API_KEY"], label: "OpenAI", rotate: "https://platform.openai.com/api-keys", hosts: ["api.openai.com"] },
  anthropic: { vars: ["ANTHROPIC_API_KEY"], label: "Anthropic", rotate: "https://platform.claude.com/settings/keys", hosts: ["api.anthropic.com"] },
  gemini: { vars: ["GEMINI_API_KEY"], label: "Google Gemini", rotate: "https://aistudio.google.com/app/apikey", hosts: ["generativelanguage.googleapis.com"] },
  google: { vars: ["GOOGLE_API_KEY"], label: "Google", rotate: "https://console.cloud.google.com/apis/credentials", hosts: ["*.googleapis.com"] },
  openrouter: { vars: ["OPENROUTER_API_KEY"], label: "OpenRouter", rotate: "https://openrouter.ai/settings/keys", hosts: ["openrouter.ai"] },
  groq: { vars: ["GROQ_API_KEY"], label: "Groq", rotate: "https://console.groq.com/keys", hosts: ["api.groq.com"] },
  mistral: { vars: ["MISTRAL_API_KEY"], label: "Mistral", rotate: "https://console.mistral.ai/api-keys", hosts: ["api.mistral.ai"] },
  replicate: { vars: ["REPLICATE_API_TOKEN"], label: "Replicate", rotate: "https://replicate.com/account/api-tokens", hosts: ["api.replicate.com"] },
  huggingface: { vars: ["HF_TOKEN"], label: "Hugging Face", rotate: "https://huggingface.co/settings/tokens", hosts: ["api-inference.huggingface.co", "huggingface.co"] },
  elevenlabs: { vars: ["ELEVENLABS_API_KEY"], label: "ElevenLabs", rotate: "https://elevenlabs.io/app/developers/api-keys", hosts: ["api.elevenlabs.io"] },
  deepgram: { vars: ["DEEPGRAM_API_KEY"], label: "Deepgram", rotate: "https://console.deepgram.com/", hosts: ["api.deepgram.com"] },
  stripe: { vars: ["STRIPE_SECRET_KEY"], label: "Stripe", rotate: "https://dashboard.stripe.com/apikeys", hosts: ["api.stripe.com"] },
  github: { vars: ["GITHUB_TOKEN"], label: "GitHub", rotate: "https://github.com/settings/tokens", hosts: ["api.github.com"] },
  vercel: { vars: ["VERCEL_TOKEN"], label: "Vercel", rotate: "https://vercel.com/account/settings/tokens", hosts: ["api.vercel.com"] },
  cloudflare: { vars: ["CLOUDFLARE_API_TOKEN"], label: "Cloudflare", rotate: "https://dash.cloudflare.com/profile/api-tokens", hosts: ["api.cloudflare.com"] },
  resend: { vars: ["RESEND_API_KEY"], label: "Resend", rotate: "https://resend.com/api-keys", hosts: ["api.resend.com"] },
  sendgrid: { vars: ["SENDGRID_API_KEY"], label: "SendGrid", rotate: "https://app.sendgrid.com/settings/api_keys", hosts: ["api.sendgrid.com"] },
  twilio: { vars: ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN"], label: "Twilio", rotate: "https://console.twilio.com/", hosts: ["api.twilio.com"] },
  slack: { vars: ["SLACK_BOT_TOKEN"], label: "Slack", rotate: "https://api.slack.com/apps", hosts: ["slack.com"] },
  notion: { vars: ["NOTION_API_KEY"], label: "Notion", rotate: "https://www.notion.so/profile/integrations", hosts: ["api.notion.com"] },
  linear: { vars: ["LINEAR_API_KEY"], label: "Linear", rotate: "https://linear.app/settings/account/security", hosts: ["api.linear.app"] },
  figma: { vars: ["FIGMA_ACCESS_TOKEN"], label: "Figma", rotate: "https://www.figma.com/settings", hosts: ["api.figma.com"] },
  unsplash: { vars: ["UNSPLASH_ACCESS_KEY"], label: "Unsplash", rotate: "https://unsplash.com/oauth/applications", hosts: ["api.unsplash.com"] },
  supabase: {
    vars: ["SUPABASE_URL", "SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"],
    label: "Supabase",
    rotate: "https://supabase.com/dashboard/project/_/settings/api-keys",
    hosts: ["*.supabase.co"],
  },
  aws: {
    vars: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"],
    label: "AWS",
    rotate: "https://console.aws.amazon.com/iam/home#/security_credentials",
    hosts: ["*.amazonaws.com"],
  },
  postgres: { vars: ["DATABASE_URL"], label: "Postgres" },
  mongodb: { vars: ["MONGODB_URI"], label: "MongoDB" },
  redis: { vars: ["REDIS_URL"], label: "Redis" },
  pinecone: { vars: ["PINECONE_API_KEY"], label: "Pinecone", hosts: ["*.pinecone.io"] },
  // An OAuth client limited to the policy file (hush tailnet grant); the API
  // access token is the broader, longer-lived alternative.
  tailscale: { vars: ["TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET"], label: "Tailscale", rotate: "https://login.tailscale.com/admin/settings/oauth", hosts: ["api.tailscale.com"] },
  "tailscale-token": { vars: ["TAILSCALE_API_KEY"], label: "Tailscale API token", rotate: "https://login.tailscale.com/admin/settings/keys", hosts: ["api.tailscale.com"] },
  postmark: { vars: ["POSTMARK_SERVER_TOKEN"], label: "Postmark", rotate: "https://account.postmarkapp.com/servers", hosts: ["api.postmarkapp.com"] },
  mailgun: { vars: ["MAILGUN_API_KEY"], label: "Mailgun", rotate: "https://app.mailgun.com/settings/api_security", hosts: ["api.mailgun.net", "api.eu.mailgun.net"] },
  algolia: { vars: ["ALGOLIA_APP_ID", "ALGOLIA_API_KEY"], label: "Algolia", rotate: "https://dashboard.algolia.com/account/api-keys/all", hosts: ["*.algolia.net", "*.algolianet.com"] },
  sentry: { vars: ["SENTRY_AUTH_TOKEN", "SENTRY_DSN"], label: "Sentry", rotate: "https://sentry.io/settings/account/api/auth-tokens/", hosts: ["sentry.io", "*.ingest.sentry.io"] },
  datadog: { vars: ["DD_API_KEY", "DD_APP_KEY"], label: "Datadog", rotate: "https://app.datadoghq.com/organization-settings/api-keys", hosts: ["api.datadoghq.com", "api.datadoghq.eu"] },
  planetscale: { vars: ["PLANETSCALE_SERVICE_TOKEN"], label: "PlanetScale", rotate: "https://app.planetscale.com/~/settings/service-tokens", hosts: ["api.planetscale.com"] },
  neon: { vars: ["NEON_API_KEY"], label: "Neon", rotate: "https://console.neon.tech/app/settings/api-keys", hosts: ["console.neon.tech"] },
  upstash: { vars: ["UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"], label: "Upstash", rotate: "https://console.upstash.com/", hosts: ["*.upstash.io"] },
  turso: { vars: ["TURSO_AUTH_TOKEN", "TURSO_DATABASE_URL"], label: "Turso", rotate: "https://turso.tech/app", hosts: ["api.turso.tech"] },
  fly: { vars: ["FLY_API_TOKEN"], label: "Fly.io", rotate: "https://fly.io/user/personal_access_tokens", hosts: ["api.machines.dev", "api.fly.io"] },
  render: { vars: ["RENDER_API_KEY"], label: "Render", rotate: "https://dashboard.render.com/u/settings#api-keys", hosts: ["api.render.com"] },
  railway: { vars: ["RAILWAY_TOKEN"], label: "Railway", rotate: "https://railway.com/account/tokens", hosts: ["backboard.railway.com"] },
  netlify: { vars: ["NETLIFY_AUTH_TOKEN"], label: "Netlify", rotate: "https://app.netlify.com/user/applications#personal-access-tokens", hosts: ["api.netlify.com"] },
  digitalocean: { vars: ["DIGITALOCEAN_ACCESS_TOKEN"], label: "DigitalOcean", rotate: "https://cloud.digitalocean.com/account/api/tokens", hosts: ["api.digitalocean.com"] },
  heroku: { vars: ["HEROKU_API_KEY"], label: "Heroku", rotate: "https://dashboard.heroku.com/account/applications/authorizations", hosts: ["api.heroku.com"] },
  shopify: { vars: ["SHOPIFY_API_KEY", "SHOPIFY_API_SECRET"], label: "Shopify", rotate: "https://partners.shopify.com/", hosts: ["*.myshopify.com"] },
  square: { vars: ["SQUARE_ACCESS_TOKEN"], label: "Square", rotate: "https://developer.squareup.com/apps", hosts: ["connect.squareup.com", "connect.squareupsandbox.com"] },
  paypal: { vars: ["PAYPAL_CLIENT_ID", "PAYPAL_CLIENT_SECRET"], label: "PayPal", rotate: "https://developer.paypal.com/dashboard/applications/live", hosts: ["api-m.paypal.com", "api-m.sandbox.paypal.com"] },
  clerk: { vars: ["CLERK_SECRET_KEY", "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY"], label: "Clerk", rotate: "https://dashboard.clerk.com/", hosts: ["api.clerk.com"] },
  auth0: { vars: ["AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET"], label: "Auth0", rotate: "https://manage.auth0.com/dashboard/", hosts: ["*.auth0.com"] },
  npm: { vars: ["NPM_TOKEN"], label: "npm", rotate: "https://www.npmjs.com/settings/~/tokens", hosts: ["registry.npmjs.org"] },
  pypi: { vars: ["PYPI_API_TOKEN"], label: "PyPI", rotate: "https://pypi.org/manage/account/token/", hosts: ["upload.pypi.org", "pypi.org"] },
  docker: { vars: ["DOCKER_PASSWORD", "DOCKER_USERNAME"], label: "Docker Hub", rotate: "https://app.docker.com/settings/personal-access-tokens", hosts: ["hub.docker.com", "registry-1.docker.io"] },
};

export const SCOPE_SEP = "/";

/**
 * The name a set gets when someone creates one "for a service" — fal +
 * account "acme" is the set named "fal/acme". This is the one function that
 * needs to know the "/" convention, so the CLI and MCP surfaces that create
 * such a set never have to encode it themselves.
 */
export const setNameFor = (service: string, account: string): string =>
  `${service}${SCOPE_SEP}${account}`;


export const knownVars = (service: string): string[] =>
  CATALOG[service.toLowerCase()]?.vars ?? [];

export const serviceLabel = (service: string): string =>
  CATALOG[service.toLowerCase()]?.label ?? service;

/** Best-guess service for an env var name, used to suggest `hush add`. */
export function serviceForVar(varName: string): string | null {
  for (const [service, def] of Object.entries(CATALOG)) {
    if (def.vars.includes(varName)) return service;
  }
  return null;
}

/**
 * CLI name -> service, so "set up wrangler" can find the Cloudflare token
 * without the user having to know which variable it authenticates with.
 */
export const TOOL_HINTS: Record<string, string> = {
  genmedia: "fal",
  fal: "fal",
  openai: "openai",
  claude: "anthropic",
  anthropic: "anthropic",
  gemini: "gemini",
  replicate: "replicate",
  elevenlabs: "elevenlabs",
  gh: "github",
  git: "github",
  stripe: "stripe",
  vercel: "vercel",
  wrangler: "cloudflare",
  supabase: "supabase",
  aws: "aws",
  psql: "postgres",
  mongosh: "mongodb",
  "redis-cli": "redis",
  twilio: "twilio",
  resend: "resend",
  hf: "huggingface",
};

/** Which service a command most likely needs. */
export function serviceForTool(tool: string): string | null {
  const base = tool.split("/").pop()!.replace(/\.(js|mjs|py|sh)$/, "").toLowerCase();
  return TOOL_HINTS[base] ?? (CATALOG[base] ? base : null);
}

/** Where to replace the credential a variable holds, when hush knows. */
export function rotationUrl(varName: string): string | null {
  const service = serviceForVar(varName);
  return service ? (CATALOG[service].rotate ?? null) : null;
}

/** Suggested official API hosts for a set, inferred from its service name and variable names. */
export function suggestedHostsForSet(setName: string, keys: readonly string[]): string[] {
  const out = new Set<string>();
  const base = setName.toLowerCase().split(/[/_-]/)[0];
  if (base && CATALOG[base]?.hosts) {
    for (const h of CATALOG[base].hosts!) out.add(h);
  }
  for (const k of keys) {
    const svc = serviceForVar(k);
    if (svc && CATALOG[svc]?.hosts) {
      for (const h of CATALOG[svc].hosts!) out.add(h);
    }
  }
  return [...out];
}
