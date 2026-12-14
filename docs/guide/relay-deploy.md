# Deploying a hush Approval Relay

`hush relay serve` is an untrusted, zero-knowledge mailbox for remote approvals. Every message is end-to-end encrypted and signed between your paired devices (see `src/relay.ts`), held in memory for at most 10 minutes, and capped at 64 MB total across all mailboxes.

Because `hush` refuses plain HTTP for non-localhost relays, always put a public or tailnet relay behind HTTPS.

## Option 1 — Tailscale Serve (zero public exposure)

On your laptop or always-on home node:

```sh
hush relay serve
tailscale serve --bg --https=8443 http://127.0.0.1:8787
```

Then pair from any machine on your tailnet:

```sh
hush approvals pair --relay https://<your-machine>.ts.net:8443
```

## Option 2 — Docker + Caddy

Build and run the multi-stage non-root container from [deploy/relay/Dockerfile](../../deploy/relay/Dockerfile):

```sh
docker build -f deploy/relay/Dockerfile -t hush-relay .
docker run -d --name hush-relay --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8787:8787 hush-relay
```

Caddyfile:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8787 {
        flush_interval -1
    }
}
```

## Option 3 — Fly.io

```toml
# fly.toml
app = "my-hush-relay"
primary_region = "iad"

[build]
  dockerfile = "deploy/relay/Dockerfile"

[http_service]
  internal_port = 8787
  force_https = true
  auto_stop_machines = "off"
  min_machines_running = 1
```

```sh
fly deploy
hush approvals pair --relay https://my-hush-relay.fly.dev
```

## Option 4 — Cloudflare Tunnel

```sh
cloudflared tunnel --url http://127.0.0.1:8787
```

Use the generated `https://*.trycloudflare.com` (or your named tunnel hostname) as `--relay`.
