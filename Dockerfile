# Pinned for reproducible builds; Dependabot (docker ecosystem) proposes upgrades.
FROM oven/bun:1.5.0-alpine
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production
COPY src ./src
# The image ships a non-root `bun` account; the session secret arrives as a Docker secret file.
USER bun
ENV PORT=3200 SESSION_SECRET_FILE=/run/secrets/session_secret
EXPOSE 3200
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["bun", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3200) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
CMD ["bun", "run", "src/server.ts"]
