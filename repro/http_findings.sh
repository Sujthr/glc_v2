#!/usr/bin/env bash
# Reproductions for the HTTP-reachable Section 6 findings.
# Usage: URL=http://127.0.0.1:8111 bash repro/http_findings.sh
set -u
URL="${URL:-http://127.0.0.1:8111}"
CT='Content-Type: application/json'
MT='--max-time 8'
line() { printf '\n===== %s =====\n' "$1"; }

line "A1 — public data plane, no auth (expect a provider/5xx/timeout, NOT 401/403)"
curl -s $MT -o /dev/null -w "POST /v1/chat   -> %{http_code}\n" -X POST "$URL/v1/chat"  -H "$CT" -d '{"prompt":"hello"}'
curl -s $MT -o /dev/null -w "POST /v1/embed  -> %{http_code}\n" -X POST "$URL/v1/embed" -H "$CT" -d '{"text":"hi"}'

line "A2 — unauthenticated info disclosure (expect 200 for all)"
for p in /v1/status /v1/providers /v1/capabilities /v1/cost/by_agent /v1/calls /docs /openapi.json; do
  curl -s $MT -o /dev/null -w "$p -> %{http_code}\n" "$URL$p"
done
echo "--- /v1/providers body (leaks provider order + models) ---"
curl -s $MT "$URL/v1/providers"; echo

line "C4 — verbose upstream errors (raw provider error / endpoint leak to client)"
curl -s $MT -X POST "$URL/v1/chat" -H "$CT" -d '{"prompt":"hi","provider":"gemini"}'; echo

line "C5 — no rate limit on public data plane (8 rapid embeds -> no 429)"
codes=$(for i in $(seq 1 8); do
  curl -s $MT -o /dev/null -w "%{http_code} " -X POST "$URL/v1/embed" -H "$CT" -d '{"text":"x"}'
done)
echo "$codes"; echo "(no 429 => no rate limiting on the data plane)"
