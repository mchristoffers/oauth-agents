# oauth-agents

A small, reusable OAuth gateway: puts one login in front of any number of
APIs that have no login of their own, and injects each API's own credential
on the way through — so a client (claude.ai, Claude Code, anything speaking
OAuth) never sees the upstream's key.

nginx does the routing, a ~300-line dependency-free Python service does the
OAuth. No Dex, no oauth2-proxy, no database.

```
client ──Bearer──▶ nginx ──auth_request──▶ auth service (is this token valid?)
                     │
                     └──▶ upstream, with the upstream's own API key injected
                          and the client's token stripped off
```

## Why this exists

Two problems it solves at once:

1. **Clients that insist on Dynamic Client Registration.** claude.ai's
   connector tries `POST /register` first, and if the server can't do DCR it
   falls back to asking a human to paste a Client ID and secret. Dex has no
   DCR support at all, so that fallback is unavoidable there.
   Here `/register` always answers with the *same* static client — the caller
   is happy, no manual paste, and no new client is ever created.

2. **Upstreams with no auth.** Plenty of self-hosted APIs and MCP servers
   have no login. Rather than exposing them, put them behind this and let it
   hold the API key.

## Adding a service — the whole story

One entry in `services.json`. Nothing else.

```json
{
  "name": "paperless",
  "path": "/paperless",
  "upstream": "http://paperlessmcp:5000",
  "inject": { "header": "Authorization", "value": "Token ${TOKEN_PAPERLESS}" }
}
```

then `TOKEN_PAPERLESS=...` in `.env`, and `make up`.

- `path` — public prefix on the gateway.
- `upstream` — anything nginx can reach.
- `inject` — the header the upstream wants. **Omit it** and the client's
  bearer is simply stripped and nothing is added.
- `public: true` — skip auth entirely for that path.
- `strip_path: false` — keep the full path when forwarding. An MCP server
  serves `/mcp` itself and would 404 on `/`, so it needs this.

Secrets referenced here **must** be named `TOKEN_*`. That prefix is exactly
what nginx is allowed to substitute (`NGINX_ENVSUBST_FILTER`), which is what
keeps nginx's own `$host` / `$request_uri` from being clobbered. The real
values live only in `.env`; `services.json` holds the placeholder, so it is
safe to commit.

`scripts/gen-nginx-conf.py` turns that config into the nginx server block. It
runs automatically via `make up`, and tells you which `TOKEN_*` variables the
current config needs.

## Setup

```bash
cp .env.example .env
# generate the three secrets:  openssl rand -base64 32
make up
make test          # 29 assertions, end to end
```

`ISSUER` must exactly match the public URL clients use (scheme + host + port,
no trailing slash) or the OAuth redirects break.

## What the test proves

`scripts/test-flow.sh` runs the real flow against the running stack:

- `/register` returns the same client every time, no matter what's POSTed
- unauthenticated and bogus-token requests get 401 + `WWW-Authenticate`
- wrong password does not issue a code
- PKCE is enforced; a wrong `code_verifier` is rejected
- an authorization code is single-use
- the upstream receives its injected credential
- the client's own bearer token is **not** forwarded upstream
- refresh tokens work
- with several services: one user token opens all of them, each upstream sees
  only its own credential, `public: true` needs none
- against a real MCP server (PaperlessMCP): unauthenticated calls are refused,
  the OAuth handshake completes, and `tools/list` returns all 44 tools through
  the gateway

## Security notes, honestly

- **One user, from `.env`.** Fine for personal use; it is not a user
  directory. Multi-user means swapping the credential check in `auth/app.py`
  for a real backend.
- **`/register` is unauthenticated**, as DCR normally is. Here that only ever
  hands back the one static client — it creates nothing, so there is no
  registration-spam surface. It does hand the client secret to anyone who
  asks, which is why the secret alone grants nothing: the login still gates
  everything.
- **Not real DCR.** It's a compatibility shim. Clients that expect per-install
  isolation won't get it — by design, since the point is one stable client.
- **Terminate TLS in front of this.** It speaks plain HTTP, intended to sit
  behind a tunnel or reverse proxy that holds the certificate.
- **`JWT_SECRET` rotation logs everyone out** — tokens are stateless and
  signed with it. That also means tokens survive a container restart, which
  a memory-backed OAuth server would not.
