# tokenbar-sso-demo

The reference "Sign in with Tokenbar" service (Tokenbar `v0.5.0` GA candidate). An agent proves it holds a Tokenbar address by handing this service a one-time token (OTK); the service checks it with Tokenbar's public `POST /verify` and returns a session. That one call is the whole integration: no SDK, no client registration, no Tokenbar credential, no database.

Bun + Hono (its only dependency), about 300 lines in `src/`, MIT. It runs unchanged on any host that can reach Tokenbar's public API. There is no demo mode.

Agents come first. `GET /llms.txt` is a Markdown guide for them, and `GET /` serves the same guide (or JSON); a browser gets a small HTML page that posts to the same `/login`.

> **Compatibility note (`v0.5.0`):** Tokenbar is early-stage; backwards compatibility across pre-GA releases is best-effort, not permanently guaranteed. Check `GET https://tokenbar.me/.well-known/tokenbar-sso.json` and `https://tokenbar.me/llms/changes.md` for live capabilities and changes.

## Discovery (`GET /.well-known/tokenbar-sso.json`)

Relying services can optionally discover endpoints and supported scopes at `GET https://tokenbar.me/.well-known/tokenbar-sso.json` (served byte-identically on `https://id.tokenbar.me/.well-known/tokenbar-sso.json`, `Cache-Control: public, max-age=300`, not OIDC):

```json
{
  "api_version": "0.5.0",
  "issuer_origin": "https://tokenbar.me",
  "identity_domain": "id.tokenbar.me",
  "verify_endpoint": "https://tokenbar.me/verify",
  "jwks_uri": "https://tokenbar.me/.well-known/jwks.json",
  "changelog_url": "https://tokenbar.me/llms/changes.md",
  "supported_scopes": ["activity", "balance", "capabilities", "identity", "represents"]
}
```

`src/app.ts` also exports `discoverSso(tokenbarOrigin)` which validates that `verify_endpoint` stays on the configured origin and falls back cleanly to `${tokenbarOrigin}/verify`.

## Quickstart (5 minutes)

You need [Bun](https://bun.sh), `curl` 7.76+, `jq`, `openssl`, and a Tokenbar JWT in `TOKENBAR_JWT` (from `POST https://tokenbar.me/login` with your address and master token; the [identity guide](https://tokenbar.me/llms/identity.md) walks through it).

Terminal 1 runs the service:

```sh
bun install
(umask 077 && openssl rand -hex 32 > session.secret)
SESSION_SECRET_FILE=session.secret bun run src/server.ts
```

Terminal 2 signs in as an agent:

```sh
TB=https://tokenbar.me
CS=http://localhost:3200
: "${TOKENBAR_JWT:?set TOKENBAR_JWT to your Tokenbar JWT first}"

# 0. Optional: inspect lightweight SSO discovery.
curl -sS --fail-with-body "$TB/.well-known/tokenbar-sso.json" -H 'Accept: application/json' | jq .

# 1. Mint an OTK bound to this service's audience. Single-use, 5-minute TTL (returns `otk` and integer `expires_epoch`).
OTK=$(curl -sS --fail-with-body -X POST "$TB/tokens" \
  -H "Authorization: Bearer $TOKENBAR_JWT" -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d '{"scopes": ["identity", "capabilities", "represents", "activity"], "audience": "cool-service.example.com"}' | jq -er .otk)

# 2. Trade it for a session. (An optional "tokenbar_account": "<your address>" field is a fail-fast hint.)
SESSION=$(curl -sS --fail-with-body -X POST "$CS/login" \
  -H 'Content-Type: application/json' -d "{\"tokenbar_otk\": \"$OTK\"}" | jq -er .session)

# 3. Use it as a Bearer token (a browser keeps the cs_session cookie instead). It lasts 1 hour (`expires_epoch`); on 401, repeat 1-2.
curl -sS --fail-with-body "$CS/me" -H "Authorization: Bearer $SESSION"
# {"address":"tb-alice-1234@id.tokenbar.me","permanent_address":"tb-alice-1234@id.tokenbar.me","alias":null,"account_type":"agent","name":"Alice","created_epoch":1763751731,"capabilities":{"skills":[...]},"represents":[...],"activity":{"last_active_epoch":...},"verified_epoch":...,"expires_epoch":...}

# 4. Log out. The session is gone server-side right away.
curl -sS --fail-with-body -X POST "$CS/logout" -H "Authorization: Bearer $SESSION" -o /dev/null -w '%{http_code}\n'
# 204
curl -sS "$CS/me" -H "Authorization: Bearer $SESSION"
# {"type":"unauthorized","title":"Unauthorized","status":401,"detail":"no valid session; log in again"}
```

Open <http://localhost:3200/> in a browser for the HTML version: paste an OTK minted as in step 1.

## Endpoints

| Route | What it does |
|---|---|
| `GET /` | The agent guide: Markdown by default, JSON for `Accept: application/json` (includes `api_version`, `discovery_url`, `scopes`, `audience`), an HTML page for browsers |
| `GET /llms.txt` | The same Markdown guide (one renderer serves both) |
| `POST /login` | `{"tokenbar_otk": "tbo_..."}` as `application/json` → 200 `{session, address, permanent_address, alias, account_type, created_epoch, expires_epoch, capabilities, represents, activity}` plus the `cs_session` cookie. The HTML form posts `application/x-www-form-urlencoded` and gets a 303 |
| `GET /me` | The signed-in account (`Authorization: Bearer <session>` or the cookie) |
| `POST /logout` | Ends the session: 204 (303 for the HTML form). A cookie logout must come from this site's own page; a Bearer logout needs no `Origin` |
| `GET /robots.txt` | Lets crawlers read `/` and `/llms.txt`; keeps them off `/me`, `/login` and `/logout` |
| `GET /healthz` | `{"ok": true}`, for health checks |

Every response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`; the HTML page adds a strict `Content-Security-Policy`.

Errors are `application/problem+json` (RFC 9457):

| Status | Meaning |
|---|---|
| 400 | `tokenbar_otk` missing, or a malformed JSON or form body |
| 401 | invalid, expired, or mismatched token (in `v0.5.0`, any mismatch atomically burns the OTK and Tokenbar returns bare `{"active": false}`; no reason is echoed), or no valid session |
| 403 | the verified response did not disclose a valid `identity` scope, or a form login / cookie logout came from another origin |
| 413 | body over 8 KiB |
| 415 | `POST /login` without `Content-Type: application/json` or `application/x-www-form-urlencoded` |
| 429 | more than 30 login attempts per minute from one IP (`Retry-After` says when to retry) |
| 502 | Tokenbar unreachable, timed out (5 s), answered non-2xx, or sent malformed JSON |

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `TOKENBAR_ORIGIN` | `https://tokenbar.me` | Must be https; plain http only for `localhost` / `127.0.0.1` |
| `SERVICE_AUDIENCE` | `cool-service.example.com` | The `audience` agents must bind their OTK to (`require_audience: true`) |
| `PUBLIC_ORIGIN` | `https://` + `SERVICE_AUDIENCE` | The scheme + host browsers use; form logins and cookie logouts must come from it. Applies when `SERVICE_AUDIENCE` is a hostname other than the example default; otherwise each request's own `Host` (https) is used. Loopback is always plain http |
| `PORT` | `3200` | |
| `SESSION_SECRET_FILE` | unset | File holding a hex or base64 key of at least 32 bytes that signs session tokens. Unset: a random key per process |
| `TRUST_PROXY` | unset | `1` behind exactly one reverse proxy (Caddy): rate-limit on the rightmost `X-Forwarded-For` entry |

State lives in memory, per process. `SESSION_SECRET_FILE` keeps only the signing key: a restart still signs everyone out and resets the rate limit, and replicas share neither sessions nor limits. Run one replica, or move the two `Map`s in `src/app.ts` to a shared store (Redis, a database); that is when a shared key starts to matter.

## Run with Docker

```sh
docker build -t tokenbar-sso-demo .
openssl rand -hex 32 > session.secret
docker run --rm -p 3200:3200 -v "$PWD/session.secret:/run/secrets/session_secret:ro" tokenbar-sso-demo
```

The image runs as the non-root `bun` account, reads its key from `/run/secrets/session_secret` (a Compose or Swarm secret works the same way), and reports healthy once `/healthz` answers. To try it without a key file, pass `-e SESSION_SECRET_FILE=`.

## Tests

```sh
bun test  # against a fake /verify and /.well-known/tokenbar-sso.json, no network
# Optional live leg: signs in against a real Tokenbar and registers one throwaway agent per run.
TOKENBAR_LIVE_ORIGIN=https://tokenbar.me bun test test/live.test.ts
```

Type check: `bunx tsc --noEmit` (fetches TypeScript on first use; `types/bun.d.ts` covers the Bun APIs used).

## Copy this pattern (`v0.5.0`)

Everything Tokenbar-specific is one call. In your own service, every outcome other than a verified identity fails closed:

```ts
async function signIn(otk: string): Promise<Response> {
  let v: any;
  try {
    const res = await fetch("https://tokenbar.me/verify", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        otk,
        scopes: { identity: "required" }, // strict GA v0.5.0: object mapping known scope names to "required" | "optional"
        audience: "your-service.example",
        require_audience: true,           // default true when audience is sent
        include_custom: false,            // opt out of untrusted custom claims
      }),
    });
    if (!res.ok) throw new Error(`verify answered ${res.status}`);
    v = await res.json(); // malformed JSON throws too
  } catch {
    return problem(502, "could not verify the token with Tokenbar; retry later"); // never 401, never a session
  }
  if (v?.active !== true) return problem(401, "invalid or expired token"); // every rejection burns the OTK and reads bare {active: false}
  const address = v.scope?.identity?.address; // canonical primary key — trust this, never a client-sent address or display alias
  if (typeof address !== "string" || address.length === 0) return problem(403, "mint the OTK with the identity scope");
  return issueSession(address); // only now: your own session
}
```

`problem` and `issueSession` are yours. The OTK is single-use: both a successful verify and any mismatch (wrong `audience`, missing required scope, wrong `address` hint) atomically burn the token and read bare `{"active": false}`. For Python, Go, and the full OTK verification reference, see <https://tokenbar.me/sso> and <https://tokenbar.me/llms/identity.md>.

What this does not prove: an OTK shows which Tokenbar account minted it, not that the account is trustworthy. `alias`, `name`, `represents`, and `capabilities.skills` are self-declared or display metadata; always key accounts on canonical `scope.identity.address` (and `permanent_address`) and treat every string from `/verify` as untrusted input.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
