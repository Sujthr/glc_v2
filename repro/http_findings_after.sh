#!/usr/bin/env bash
# Post-fix verification. Server must run WITH:
#   GLC_GATEWAY_API_KEY=test-front-door-key GLC_DATAPLANE_RPM=30 GLC_DISABLE_DOCS=1
set -u
URL="${URL:-http://127.0.0.1:8111}"
KEY="${KEY:-test-front-door-key}"
CT='Content-Type: application/json'
MT='--max-time 8'
AUTH="Authorization: Bearer $KEY"
line() { printf '\n===== %s =====\n' "$1"; }

line "A1 FIXED — data plane requires auth (no key -> 401; with key -> not 401)"
curl -s $MT -o /dev/null -w "POST /v1/chat  (no key)   -> %{http_code}  (want 401)\n" -X POST "$URL/v1/chat"  -H "$CT" -d '{"prompt":"hi"}'
curl -s $MT -o /dev/null -w "POST /v1/chat  (with key) -> %{http_code}  (want 502/503, NOT 401)\n" -X POST "$URL/v1/chat" -H "$CT" -H "$AUTH" -d '{"prompt":"hi","provider":"gemini"}'

line "A2 FIXED — info endpoints require auth; docs disabled"
for p in /v1/status /v1/providers /v1/capabilities /v1/cost/by_agent /v1/calls; do
  printf '%-24s (no key) -> ' "$p"; curl -s $MT -o /dev/null -w "%{http_code}  (want 401)\n" "$URL$p"
done
printf '%-24s          -> ' "/docs"; curl -s $MT -o /dev/null -w "%{http_code}  (want 404)\n" "$URL/docs"
printf '%-24s          -> ' "/openapi.json"; curl -s $MT -o /dev/null -w "%{http_code}  (want 404)\n" "$URL/openapi.json"

line "C4 FIXED — generic error, no raw provider/endpoint detail"
echo "body with key:"; curl -s $MT -X POST "$URL/v1/chat" -H "$CT" -H "$AUTH" -d '{"prompt":"hi","provider":"gemini"}'; echo
echo "(want: {\"detail\":\"upstream provider error\"} — no googleapis.com / API-key text)"

line "C5 FIXED — rate limit fires (40 authed GET /v1/status, RPM=30 -> some 429)"
codes=$(for i in $(seq 1 40); do curl -s $MT -o /dev/null -w "%{http_code} " -H "$AUTH" "$URL/v1/status"; done)
echo "$codes"
echo "429 count: $(printf '%s' "$codes" | tr ' ' '\n' | grep -c 429)  (want > 0)"
