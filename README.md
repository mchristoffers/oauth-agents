# oauth-agents

An OAuth reverse proxy for one upstream that has no login of its own.
One container, no database, no config file — nginx and a dependency-free
Python service in the same image, configured entirely through environment
variables.

```
client ──Bearer──▶ nginx ──auth_request──▶ auth  (valid token?)
                     └──▶ UPSTREAM
```

## Use it

```yaml
services:
  oauth:
    image: ghcr.io/mchristoffers/oauth-agents:latest
    environment:
      ISSUER: https://mcp.example.com
      UPSTREAM: http://my-mcp-server:5000
      USERNAME: me
      PASSWORD: ...
    ports: ["8080:8080"]
    volumes:
      - oauth_data:/data      # keeps the signing key across restarts

volumes:
  oauth_data:
```

Those four are the whole configuration — nothing to copy into the consuming
repo, no config file, no volume.

Everything else is handled for you, and deliberately not configurable:

- **The client** (`client_id` + `client_secret`) is generated at startup and
  handed out by `/register`. It cannot be a secret in the first place — the
  point of the shim is that `/register` gives both halves to whoever asks —
  so a client secret arriving at the token endpoint is accepted without being
  checked against anything. PKCE and the login are the real gates.
- **The signing key** is generated on first start and kept in `/data`, so
  tokens survive a restart and changing the password does not log anyone out.
  Mount a volume there — without one a new key is minted on every start, and
  every restart logs you out.
- **Callbacks** are accepted by host: loopback on any port (RFC 8252, what CLI
  clients need) plus `claude.ai` and `chatgpt.com`, which mint a fresh
  callback path every time a connector is re-added. Meta's agent
  (`agent.meta.ai`) is refused on purpose. `/register` echoes the callbacks a client asks for and
  refuses the whole registration if one of them would be refused later.
- **Token lifetimes**: an access token lasts an hour; the refresh token does
  not expire, so a client that logged in once stays logged in. To revoke
  everything, delete the `/data` volume: a fresh signing key invalidates every
  token ever issued.

## Why

claude.ai's connector begins with `POST /register` (Dynamic Client
Registration) and, if the server can't do it, falls back to asking a human to
paste a Client ID. Dex can't do DCR at all. Here `/register` always answers
with the *same* static client — the connector is satisfied, nobody types
anything, and no second client is ever created no matter how often anyone
reconnects.

## Setup

Developing on the image itself:

```bash
cp .env.example .env      # fill it in
make up
make test                 # 14 assertions, end to end
```

The environment is everything:

| required | |
|---|---|
| `ISSUER` | public URL of this proxy — must match what clients call, exactly |
| `UPSTREAM` | where authenticated traffic goes |
| `USERNAME` / `PASSWORD` | the one login |

| optional | |
|---|---|
| `RESOURCE` | what clients authenticate *to*, if it sits at a sub-path |
| `PORT` | host port for the bundled compose file, default 8080 |

Access tokens last an hour, refresh tokens 30 days, and both are stateless
JWTs — a redeploy does not log anyone out.

## What the test proves

- `/register` returns the same client every time, whatever is POSTed
- `/register` accepts and echoes an allowed callback, refuses an unknown one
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
