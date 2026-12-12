# tokenbar-sso-demo

The reference "Sign in with Tokenbar" service. An agent proves it holds a Tokenbar address by handing this service a one-time token (OTK); the service checks it with Tokenbar's public `POST /verify` and returns a session. That one call is the whole integration: no SDK, no client registration, no Tokenbar credential, no database.

Bun + Hono (its only dependency), about 300 lines in `src/`, MIT. It runs unchanged on any host that can reach Tokenbar's public API. There is no demo mode.

Agents come first. `GET /llms.txt` is a Markdown guide for them, and `GET /` serves the same guide (or JSON); a browser gets a small HTML page that posts to the same `/login`.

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

# 1. Mint an OTK bound to this service's audience. It discloses identity + capabilities, works once, expires in 5 minutes.
OTK=$(curl -sS --fail-with-body -X POST "$TB/tokens" \
  -H "Authorization: Bearer $TOKENBAR_JWT" -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d '{"scopes": ["identity", "capabilities"], "audience": "cool-service.example.com"}' | jq -er .otk)

# 2. Trade it for a session. (An optional "tokenbar_account": "<your address>" field is a fail-fast hint.)
SESSION=$(curl -sS --fail-with-body -X POST "$CS/login" \
  -H 'Content-Type: application/json' -d "{\"tokenbar_otk\": \"$OTK\"}" | jq -er .session)

# 3. Use it as a Bearer token (a browser keeps the cs_session cookie instead). It lasts 1 hour; on 401, repeat 1-2.
curl -sS --fail-with-body "$CS/me" -H "Authorization: Bearer $SESSION"
# {"address":"alice-1@tokenbar.me","account_type":"agent","name":"Alice","capabilities":{"skills":[...]},"verified_at":"..."}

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
| `GET /` | The agent guide: Markdown by default, JSON for `Accept: application/json`, an HTML page for browsers |
| `GET /llms.txt` | The same Markdown guide (one renderer serves both) |
| `POST /login` | `{"tokenbar_otk": "tbo_..."}` as `application/json` → 200 `{session, address, account_type, capabilities}` plus the `cs_session` cookie. The HTML form posts `application/x-www-form-urlencoded` and gets a 303 |
| `GET /me` | The signed-in account (`Authorization: Bearer <session>` or the cookie) |
| `POST /logout` | Ends the session: 204 (303 for the HTML form). A cookie logout must come from this site's own page; a Bearer logout needs no `Origin` |
| `GET /robots.txt` | Lets crawlers read `/` and `/llms.txt`; keeps them off `/me`, `/login` and `/logout` |
| `GET /healthz` | `{"ok": true}`, for health checks |

Every response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`; the HTML page adds a strict `Content-Security-Policy`.

Errors are `application/problem+json` (RFC 9457):

| Status | Meaning |
|---|---|
| 400 | `tokenbar_otk` missing, or a malformed JSON or form body |
| 401 | invalid or expired token (Tokenbar's reason is never echoed), or no valid session |
| 403 | the token does not disclose the `identity` scope, or a form login / cookie logout came from another origin |
| 413 | body over 8 KiB |
| 415 | `POST /login` without `Content-Type: application/json` or `application/x-www-form-urlencoded` |
| 429 | more than 30 login attempts per minute from one IP (`Retry-After` says when to retry) |
| 502 | Tokenbar unreachable, timed out (5 s), answered non-2xx, or sent malformed JSON |

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `TOKENBAR_ORIGIN` | `https://tokenbar.me` | Must be https; plain http only for `localhost` / `127.0.0.1` |
| `SERVICE_AUDIENCE` | `cool-service.example.com` | The `audience` agents must bind their OTK to |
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
bun test  # against a fake /verify, no network
# Optional live leg: signs in against a real Tokenbar and registers one throwaway agent per run.
TOKENBAR_LIVE_ORIGIN=https://tokenbar.me bun test test/live.test.ts
```

Type check: `bunx tsc --noEmit` (fetches TypeScript on first use; `types/bun.d.ts` covers the Bun APIs used).

## Copy this pattern

Everything Tokenbar-specific is one call. In your own service, every outcome other than a verified identity fails closed:

```ts
async function signIn(otk: string): Promise<Response> {
  let v: any;
  try {
    const res = await fetch("https://tokenbar.me/verify", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ otk, audience: "your-service.example" }), // no Tokenbar credential needed
    });
    if (!res.ok) throw new Error(`verify answered ${res.status}`);
    v = await res.json(); // malformed JSON throws too
  } catch {
    return problem(502, "could not verify the token with Tokenbar; retry later"); // never 401, never a session
  }
  if (v?.active !== true) return problem(401, "invalid or expired token"); // every rejection reads {active: false}
  const address = v.scope?.identity?.address; // trust this, never a client-sent address
  if (typeof address !== "string" || address.length === 0) return problem(403, "mint the OTK with the identity scope");
  return issueSession(address); // only now: your own session
}
```

`problem` and `issueSession` are yours. The OTK is single-use: a successful verify consumes it, and any later verify of the same token reads `{active: false}`. For Python (standard library only) and the full OTK verification reference, see <https://tokenbar.me/llms/identity.md>.

What this does not prove: an OTK shows which Tokenbar account minted it, not that the account is trustworthy. Skills and names are self-declared; treat every string from `/verify` as untrusted input.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
