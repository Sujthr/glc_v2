# Deploying the hardened gateway to Modal

Everything below runs from the repo root. Steps 1–2 need a browser and your
Modal account — they cannot be automated. Steps 3–4 are copy/paste.

## 1. Install + authenticate the Modal CLI (only you can do this)

```sh
uv sync
uv run modal setup      # opens a browser; writes ~/.modal.toml
```

## 2. Create the secrets (mock provider keys only — never real keys)

```sh
# Provider keys (mock values keep real credentials off the cloud + protect the free tier)
uv run modal secret create glc-llm-keys \
  GEMINI_API_KEY=mock-not-real GITHUB_ACCESS_TOKEN=mock-not-real \
  GROQ_API_KEY=mock-not-real NVIDIA_API_KEY=mock-not-real \
  CEREBRAS_API_KEY=mock-not-real OPEN_ROUTER_API_KEY=mock-not-real

# Front door for the public data plane (findings A1 / C5). Without this the
# gateway boots in open mode and logs a loud warning.
uv run modal secret create glc-gateway-auth \
  GLC_GATEWAY_API_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(32))") \
  GLC_DATAPLANE_RPM=60
```

## 3. Deploy

```sh
uv run modal deploy modal_app.py
```

Modal prints a public URL.

## 4. Verify the hardening is live

```sh
URL=<your-modal-url>
KEY=<the GLC_GATEWAY_API_KEY you set in step 2>   # read it back: uv run modal secret list / your notes

curl -s "$URL/healthz"                                             # {"ok": true, ...}
curl -s -o /dev/null -w "%{http_code}\n" "$URL/docs"               # 404  (A2: Swagger disabled)
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$URL/v1/chat" \
  -H 'Content-Type: application/json' -d '{"prompt":"hi"}'         # 401  (A1: data plane needs auth)
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$URL/v1/chat" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"prompt":"hi","provider":"gemini"}'                         # 502  (auth passes; provider fails on mock key)
```

Notes:
- `max_containers=1` (in `modal_app.py`) keeps a single SQLite writer (finding A6).
- The audit/pairing/gateway DBs are pinned to `/data/glc` on the Volume, so
  they survive scale-to-zero (A6 — they follow `GLC_AUDIT_DB` etc., not
  `GLC_CONFIG_DIR`).
- To pin the base image by digest as well, see the comment in `modal_app.py`.
