# oauth-agents

An OAuth reverse proxy for one upstream that has no login of its own.
nginx routes, a dependency-free Python service does the OAuth, `.env` holds
the whole configuration. Two containers, no database, no config file.

```
client ──Bearer──▶ nginx ──auth_request──▶ auth  (valid token?)
                     └──▶ UPSTREAM
```

## Why

claude.ai's connector begins with `POST /register` (Dynamic Client
Registration) and, if the server can't do it, falls back to asking a human to
paste a Client ID. Dex can't do DCR at all. Here `/register` always answers
with the *same* static client — the connector is satisfied, nobody types
anything, and no second client is ever created no matter how often anyone
reconnects.

## Setup

```bash
cp .env.example .env      # fill it in
make up
make test                 # 14 assertions, end to end
```

`.env` is everything:

| | |
|---|---|
| `ISSUER` | public URL of this proxy — must match what clients call, exactly |
| `UPSTREAM` | where authenticated traffic goes |
| `USERNAME` / `PASSWORD` | the one login |
| `JWT_SECRET` | signs tokens; changing it logs everyone out |
| `CLIENT_SECRET` | handed out by `/register` |
| `CLIENT_ID` | optional, default `oauth-agents` |
| `REDIRECT_URIS` | optional, comma separated; loopback is always allowed |
| `PORT` | optional, default 8080 |

Access tokens last an hour, refresh tokens 30 days, and both are stateless
JWTs — a redeploy does not log anyone out.

## What the test proves

- `/register` returns the same client every time, whatever is POSTed
- no token and bad token are refused with 401 + `WWW-Authenticate`
- a wrong password issues no code
- PKCE is enforced, a wrong `code_verifier` is rejected
- an authorization code is single-use
- an authenticated request reaches the upstream
- the client's own token is **not** forwarded upstream
- refresh tokens work

Also verified by hand against a real MCP server (PaperlessMCP): unauthenticated
calls refused, and after login `tools/list` returns all 44 tools through the
proxy.

## Honestly

- **One user, in plaintext in `.env`.** Fine for a personal service, not a
  user directory.
- **`/register` is unauthenticated**, as DCR normally is. It creates nothing,
  so there is no spam surface, but it does hand the client secret to anyone
  who asks — that secret alone grants nothing, the login is the gate.
- **Not real DCR**, a compatibility shim. Clients expecting per-install
  isolation won't get it; one stable client is the entire point.
- **Terminate TLS in front of this.** It speaks plain HTTP, meant to sit
  behind a tunnel or a proxy that holds the certificate.
