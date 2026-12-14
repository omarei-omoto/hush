# Multi-stage container for `hush relay serve` (#13).
# Zero runtime dependencies, non-root `node` user, read-only rootfs compatible.
#
# Build from the repository root:
#   docker build -f deploy/relay/Dockerfile -t hush-relay .
# Run behind TLS (Caddy, Fly.io, Cloudflare Tunnel, or Tailscale Serve):
#   docker run --rm --read-only -p 127.0.0.1:8787:8787 hush-relay

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
COPY scripts ./scripts
RUN npm ci && npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/dist ./dist
COPY --from=build /app/package.json ./package.json
USER node
EXPOSE 8787
ENTRYPOINT ["node", "dist/cli.js", "relay", "serve", "--host", "0.0.0.0", "--port", "8787"]
