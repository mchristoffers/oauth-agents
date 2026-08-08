#!/usr/bin/env bash
# End-to-end proof that the gateway works: DCR -> login -> PKCE code ->
# token -> authenticated proxy call with the upstream credential injected.
# Every step asserts, so a silent regression fails the script.
set -euo pipefail

BASE="${ISSUER:-http://localhost:8080}"
USER_NAME="${GATEWAY_USERNAME:-admin}"
PASS="${GATEWAY_PASSWORD:-}"
pass=0
fail=0

ok()   { echo "  PASS  $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }

echo "== 1. discovery advertises a registration_endpoint =="
meta=$(curl -sf "$BASE/.well-known/oauth-authorization-server")
check "registration_endpoint" \
  "$(echo "$meta" | python3 -c 'import json,sys; print(json.load(sys.stdin)["registration_endpoint"])')" \
  "$BASE/register"

echo "== 2. /register always returns the SAME static client =="
r1=$(curl -sf -X POST "$BASE/register" -H 'Content-Type: application/json' \
      -d '{"client_name":"claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}')
r2=$(curl -sf -X POST "$BASE/register" -H 'Content-Type: application/json' \
      -d '{"client_name":"something-else","redirect_uris":["http://localhost:51823/callback"]}')
id1=$(echo "$r1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')
id2=$(echo "$r2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')
check "first  registration client_id" "$id1" "static-client"
check "second registration client_id" "$id2" "static-client"
if [ "$id1" = "$id2" ]; then ok "both registrations share one client (no new client minted)";
else bad "registrations produced different clients"; fi
SECRET=$(echo "$r1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_secret"])')

echo "== 3. unauthenticated request is refused =="
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/echo/")
check "no token -> 401" "$code" "401"
hdr=$(curl -s -D - -o /dev/null "$BASE/echo/" | tr -d '\r' | grep -i '^www-authenticate:' || true)
if [ -n "$hdr" ]; then ok "401 carries WWW-Authenticate"; else bad "401 missing WWW-Authenticate"; fi

echo "== 4. bogus token is refused =="
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/echo/" -H 'Authorization: Bearer not-a-real-token')
check "bad token -> 401" "$code" "401"

echo "== 5. authorization-code + PKCE flow =="
VERIFIER=$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')
CHALLENGE=$(python3 -c "
import hashlib,base64
print(base64.urlsafe_b64encode(hashlib.sha256('$VERIFIER'.encode()).digest()).decode().rstrip('='))")
REDIRECT="http://localhost:51823/callback"
AUTH_URL="$BASE/authorize?response_type=code&client_id=static-client&redirect_uri=$(python3 -c "
import urllib.parse;print(urllib.parse.quote('$REDIRECT',safe=''))")&code_challenge=$CHALLENGE&code_challenge_method=S256&state=xyz&scope=openid"

code=$(curl -s -o /dev/null -w '%{http_code}' "$AUTH_URL")
check "login form renders" "$code" "200"

echo "  -- wrong password must NOT issue a code --"
body=$(curl -s "$AUTH_URL" -X POST \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=definitely-wrong" \
  --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode "state=xyz" --data-urlencode "scope=openid")
if echo "$body" | grep -qi "wrong username or password"; then ok "wrong password rejected";
else bad "wrong password was not rejected"; fi

echo "  -- correct password issues a code --"
location=$(curl -s -D - -o /dev/null "$AUTH_URL" -X POST \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PASS" \
  --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode "state=xyz" --data-urlencode "scope=openid" \
  | tr -d '\r' | grep -i '^location:' | cut -d' ' -f2-)
CODE=$(python3 -c "
import urllib.parse,sys
q=urllib.parse.parse_qs(urllib.parse.urlparse('$location').query)
print(q.get('code',[''])[0])")
if [ -n "$CODE" ]; then ok "got an authorization code"; else bad "no authorization code"; exit 1; fi
STATE=$(python3 -c "
import urllib.parse
q=urllib.parse.parse_qs(urllib.parse.urlparse('$location').query)
print(q.get('state',[''])[0])")
check "state echoed back" "$STATE" "xyz"

echo "== 6. PKCE is actually enforced =="
codeonly=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/token" \
  -d "grant_type=authorization_code&code=$CODE&code_verifier=wrong-verifier&client_id=static-client&client_secret=$SECRET&redirect_uri=$REDIRECT")
check "wrong code_verifier -> 400" "$codeonly" "400"

echo "  (that consumed the code; getting a fresh one)"
location=$(curl -s -D - -o /dev/null "$AUTH_URL" -X POST \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PASS" \
  --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode "state=xyz" --data-urlencode "scope=openid" \
  | tr -d '\r' | grep -i '^location:' | cut -d' ' -f2-)
CODE=$(python3 -c "
import urllib.parse
q=urllib.parse.parse_qs(urllib.parse.urlparse('$location').query)
print(q.get('code',[''])[0])")

echo "== 7. token exchange =="
tok=$(curl -sf -X POST "$BASE/token" \
  -d "grant_type=authorization_code&code=$CODE&code_verifier=$VERIFIER&client_id=static-client&client_secret=$SECRET&redirect_uri=$REDIRECT")
ACCESS=$(echo "$tok" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
REFRESH=$(echo "$tok" | python3 -c 'import json,sys; print(json.load(sys.stdin)["refresh_token"])')
if [ -n "$ACCESS" ]; then ok "got an access token"; else bad "no access token"; exit 1; fi

echo "  -- a code is single-use --"
again=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/token" \
  -d "grant_type=authorization_code&code=$CODE&code_verifier=$VERIFIER&client_id=static-client&client_secret=$SECRET&redirect_uri=$REDIRECT")
check "code replay -> 400" "$again" "400"

echo "== 8. authenticated proxy call + credential injection =="
resp=$(curl -sf "$BASE/echo/" -H "Authorization: Bearer $ACCESS")
upstream_saw=$(echo "$resp" | python3 -c '
import json,sys
h=json.load(sys.stdin)["headers"]
print(h.get("x-upstream-auth",""))')
if [ -n "$upstream_saw" ]; then ok "upstream received the injected credential"; else bad "credential not injected"; fi
check "injected value" "$upstream_saw" "Token ${TOKEN_ECHO:-demo-upstream-token}"

leaked=$(echo "$resp" | python3 -c '
import json,sys
h=json.load(sys.stdin)["headers"]
print(h.get("authorization",""))')
if echo "$leaked" | grep -q "$ACCESS"; then
  bad "client bearer token leaked to the upstream"
else
  ok "client bearer token not forwarded upstream"
fi

who=$(echo "$resp" | python3 -c '
import json,sys
print(json.load(sys.stdin)["headers"].get("x-auth-user",""))')
check "upstream told who the user is" "$who" "$USER_NAME"

echo "== 9. refresh token works =="
tok2=$(curl -sf -X POST "$BASE/token" \
  -d "grant_type=refresh_token&refresh_token=$REFRESH&client_id=static-client&client_secret=$SECRET")
ACCESS2=$(echo "$tok2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
if [ -n "$ACCESS2" ]; then ok "refreshed the access token"; else bad "refresh failed"; fi
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/echo/" -H "Authorization: Bearer $ACCESS2")
check "refreshed token works" "$code" "200"

echo "== 10. multi-service: each upstream gets its own credential =="
# Proves the generic bit: adding a service is a services.json entry, nothing
# else. One user token opens every protected service, but each upstream sees
# only its own injected credential.
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/status/")
check "public service needs no token" "$code" "200"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/echo2/")
check "second service still protected" "$code" "401"

e2=$(curl -sf "$BASE/echo2/" -H "Authorization: Bearer $ACCESS" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["headers"].get("authorization",""))')
check "second service got its OWN token" "$e2" "Bearer ${TOKEN_ECHO2:-second-service-token}"
if [ "$e2" = "Token ${TOKEN_ECHO:-demo-upstream-token}" ]; then
  bad "services are sharing one credential"
else
  ok "services do not share credentials"
fi

echo "== 11. MCP: real protocol traffic survives the gateway =="
# Needs the paperlessmcp service in docker-compose.yml; skipped otherwise.
if curl -s -o /dev/null -w '%{http_code}' "$BASE/mcp" | grep -q 401; then
  ok "MCP endpoint refuses an unauthenticated call"

  hdrcount=$(curl -s -D - -o /dev/null -X POST "$BASE/mcp" -H 'Content-Type: application/json' \
    -d '{}' | tr -d '\r' | grep -ci '^www-authenticate' || true)
  check "exactly one WWW-Authenticate header" "$hdrcount" "1"

  res=$(curl -sf "$BASE/.well-known/oauth-protected-resource" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["authorization_servers"][0])')
  check "protected-resource points at the issuer" "$res" "$BASE"

  SID=$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACCESS" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}' \
    -D - -o /dev/null | tr -d '\r' | grep -i '^mcp-session-id:' | cut -d' ' -f2 || true)
  if [ -n "$SID" ]; then ok "MCP initialize handshake completed"; else bad "MCP initialize failed"; fi

  curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACCESS" -H "Mcp-Session-Id: $SID" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' -o /dev/null
  ntools=$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACCESS" -H "Mcp-Session-Id: $SID" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | sed 's/^data: //' \
    | python3 -c "
import json,sys
for line in sys.stdin:
    line = line.strip()
    if line.startswith('{'):
        print(len(json.loads(line)['result']['tools'])); break
else:
    print(0)")
  if [ "${ntools:-0}" -gt 0 ]; then ok "tools/list returned $ntools tools through the gateway";
  else bad "tools/list returned nothing"; fi
else
  echo "  SKIP  no /mcp service configured"
fi

echo
echo "================  $pass passed, $fail failed  ================"
[ "$fail" -eq 0 ]
