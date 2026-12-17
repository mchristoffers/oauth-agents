#!/usr/bin/env bash
# End-to-end proof against the running stack: DCR -> login -> PKCE -> token ->
# proxied request. Every step asserts, so a regression fails the script.
set -euo pipefail
[ -f .env ] && set -a && . ./.env && set +a

B="${ISSUER:-http://localhost:8080}"
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }

echo "== discovery =="
meta=$(curl -sf "$B/.well-known/oauth-authorization-server")
check "registration_endpoint" \
  "$(echo "$meta" | python3 -c 'import json,sys;print(json.load(sys.stdin)["registration_endpoint"])')" \
  "$B/register"

echo "== /register always returns the same client =="
a=$(curl -sf -X POST "$B/register" -H 'Content-Type: application/json' -d '{"client_name":"claude"}')
b=$(curl -sf -X POST "$B/register" -H 'Content-Type: application/json' -d '{"client_name":"other"}')
ida=$(echo "$a" | python3 -c 'import json,sys;print(json.load(sys.stdin)["client_id"])')
idb=$(echo "$b" | python3 -c 'import json,sys;print(json.load(sys.stdin)["client_id"])')
if [ "$ida" = "$idb" ]; then ok "one client for every registration ($ida)"; else bad "different clients"; fi
SECRET=$(echo "$a" | python3 -c 'import json,sys;print(json.load(sys.stdin)["client_secret"])')

echo "== /register checks the callbacks it is given =="
CLAUDE_CB="https://claude.ai/api/mcp/auth_callback"
m=$(curl -s -w '\n%{http_code}' -X POST "$B/register" -H 'Content-Type: application/json' \
  -d "{\"client_name\":\"claude\",\"redirect_uris\":[\"$CLAUDE_CB\"]}")
check "claude.ai callback registers" "$(echo "$m" | tail -1)" "201"
check "registered callback is echoed" \
  "$(echo "$m" | head -1 | python3 -c 'import json,sys;print(",".join(json.load(sys.stdin)["redirect_uris"]))')" "$CLAUDE_CB"
check "Meta's agent is refused" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/register" \
  -H 'Content-Type: application/json' -d '{"redirect_uris":["https://agent.meta.ai/api/hatch/oauth/callback"]}')" "400"
check "unknown callback is refused" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/register" \
  -H 'Content-Type: application/json' -d '{"redirect_uris":["https://evil.example/cb"]}')" "400"

echo "== unauthenticated is refused =="
check "no token -> 401" "$(curl -s -o /dev/null -w '%{http_code}' "$B/")" "401"
check "bad token -> 401" "$(curl -s -o /dev/null -w '%{http_code}' "$B/" -H 'Authorization: Bearer nope')" "401"
n=$(curl -s -D - -o /dev/null "$B/" | tr -d '\r' | grep -ci '^www-authenticate' || true)
check "exactly one WWW-Authenticate" "$n" "1"

echo "== login + PKCE =="
V=$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')
C=$(python3 -c "import hashlib,base64;print(base64.urlsafe_b64encode(hashlib.sha256('$V'.encode()).digest()).decode().rstrip('='))")
R="http://localhost:51823/callback"
U="$B/authorize?response_type=code&client_id=${CLIENT_ID:-oauth-agents}&redirect_uri=$(python3 -c "import urllib.parse;print(urllib.parse.quote('$R',safe=''))")&code_challenge=$C&code_challenge_method=S256&state=xyz"
check "login form" "$(curl -s -o /dev/null -w '%{http_code}' "$U")" "200"

body=$(curl -s "$U" -X POST --data-urlencode "username=$USERNAME" --data-urlencode "password=wrong" \
  --data-urlencode "redirect_uri=$R" --data-urlencode "code_challenge=$C" --data-urlencode "state=xyz")
if echo "$body" | grep -qi "wrong username or password"; then ok "wrong password rejected"; else bad "wrong password accepted"; fi

getcode() {
  curl -s -D - -o /dev/null "$U" -X POST --data-urlencode "username=$USERNAME" \
    --data-urlencode "password=$PASSWORD" --data-urlencode "redirect_uri=$R" \
    --data-urlencode "code_challenge=$C" --data-urlencode "state=xyz" \
  | tr -d '\r' | grep -i '^location:' | cut -d' ' -f2- \
  | python3 -c "import sys,urllib.parse;print(urllib.parse.parse_qs(urllib.parse.urlparse(sys.stdin.read().strip()).query).get('code',[''])[0])"
}
CODE=$(getcode)
if [ -n "$CODE" ]; then ok "got an authorization code"; else bad "no code"; exit 1; fi

echo "== PKCE is enforced =="
check "wrong verifier -> 400" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/token" \
  -d "grant_type=authorization_code&code=$CODE&code_verifier=wrong&client_secret=$SECRET&redirect_uri=$R")" "400"

CODE=$(getcode)
echo "== token exchange =="
tok=$(curl -sf -X POST "$B/token" -d "grant_type=authorization_code&code=$CODE&code_verifier=$V&client_secret=$SECRET&redirect_uri=$R")
ACCESS=$(echo "$tok" | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
REFRESH=$(echo "$tok" | python3 -c 'import json,sys;print(json.load(sys.stdin)["refresh_token"])')
if [ -n "$ACCESS" ]; then ok "got an access token"; else bad "no token"; exit 1; fi
check "code is single-use" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/token" \
  -d "grant_type=authorization_code&code=$CODE&code_verifier=$V&client_secret=$SECRET&redirect_uri=$R")" "400"

echo "== proxied request =="
# What the upstream answers is its own business (a 404 on / is fine); the
# thing being tested is that a valid token is no longer turned away.
code=$(curl -s -o /dev/null -w '%{http_code}' "$B${TEST_PATH:-/}" -H "Authorization: Bearer $ACCESS")
if [ "$code" != "401" ]; then ok "valid token accepted, request reached upstream ($code)";
else bad "valid token still rejected"; fi
leaked=$(curl -s "$B/" -H "Authorization: Bearer $ACCESS" \
  | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["headers"].get("authorization",""))
except Exception: print("")' 2>/dev/null || true)
if echo "$leaked" | grep -q "$ACCESS"; then bad "client token leaked upstream"; else ok "client token not forwarded upstream"; fi

echo "== refresh =="
A2=$(curl -sf -X POST "$B/token" -d "grant_type=refresh_token&refresh_token=$REFRESH&client_secret=$SECRET" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
code=$(curl -s -o /dev/null -w '%{http_code}' "$B${TEST_PATH:-/}" -H "Authorization: Bearer $A2")
if [ "$code" != "401" ]; then ok "refreshed token accepted"; else bad "refreshed token rejected"; fi

echo
echo "================  $pass passed, $fail failed  ================"
[ "$fail" -eq 0 ]
