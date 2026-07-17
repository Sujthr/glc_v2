"""
Modal deployment wrapper for glc_v1  (Session 12, Move 1: wrap the gateway).

This file changes NO application code. It only describes, for Modal:
  1. the container image to build,
  2. a persistent Volume for the ~/.glc config/db folder,
  3. a Secret that supplies the provider keys as environment variables,
  4. which object to serve  ->  the existing FastAPI app, glc.main:app.

Deploy with:   uv run modal deploy modal_app.py
"""

from pathlib import Path

import modal

# The Modal "app" is just a namespace for everything we deploy under this name.
app = modal.App("glc-v1-gateway")

# Path to the glc package next to this file. We copy the whole package (not just
# .py files) so its data files travel too: policy.yaml, channels.yaml,
# audit/schema.sql, and the channel catalogue.
LOCAL_GLC = Path(__file__).parent / "glc"

# The image = a Linux box with Python 3.11, the glc package copied in, and
# GLC_CONFIG_DIR pointed at the Volume mount so all databases land on
# persistent storage instead of the throwaway container filesystem.
#
# Finding A5 (reproducible build): dependencies install from
# requirements.lock.txt — the fully-pinned, per-wheel-hashed export of uv.lock
# (regenerate with:
#   uv export --frozen --no-dev --no-emit-project --no-editable -o requirements.lock.txt
# ) — with `pip install --require-hashes`, so every wheel is verified against
# its recorded hash and the loose ">=" ranges can no longer drift under us.
#
# Stronger form (optional): pin the base image by digest too. Get the current
# digest with `docker buildx imagetools inspect python:3.11-slim-bookworm` and
# swap the base line for:
#   modal.Image.from_registry("python:3.11-slim-bookworm@sha256:<DIGEST>")
# We keep debian_slim here so `modal deploy` works out of the box without a
# machine-specific digest checked into the repo.
LOCAL_LOCK = Path(__file__).parent / "requirements.lock.txt"

image = (
    modal.Image.debian_slim(python_version="3.11")
    .add_local_file(str(LOCAL_LOCK), remote_path="/tmp/requirements.lock.txt", copy=True)
    .run_commands(
        "pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock.txt"
    )
    .env({"GLC_CONFIG_DIR": "/data/glc", "GLC_DISABLE_DOCS": "1"})
    .add_local_dir(str(LOCAL_GLC), remote_path="/root/glc")
)

# A persistent Volume. The audit db, pairing db, and install token live here and
# survive restarts and redeploys. Without this, every restart wipes them.
data_volume = modal.Volume.from_name("glc-data", create_if_missing=True)

# The provider keys, injected as environment variables at runtime. Created
# separately with `modal secret create glc-llm-keys ...` (mock values only).
llm_secret = modal.Secret.from_name("glc-llm-keys")

# Front-door credentials for the public data plane (findings A1 / C5). This
# secret MUST supply GLC_GATEWAY_API_KEY so /v1/chat etc. require a bearer
# token, and should supply GLC_DATAPLANE_RPM to bound per-client request rate:
#   modal secret create glc-gateway-auth \
#       GLC_GATEWAY_API_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(32))") \
#       GLC_DATAPLANE_RPM=60
# Without it the gateway boots in open mode and logs a loud warning.
gateway_auth_secret = modal.Secret.from_name("glc-gateway-auth")


@app.function(
    image=image,
    volumes={"/data": data_volume},
    secrets=[llm_secret, gateway_auth_secret],
    # Finding A6: a single writer avoids concurrent SQLite writers corrupting
    # the audit trail. Pin to one container until per-component separation and
    # a real DB land (capstone).
    min_containers=0,  # scale to zero when idle -> protects the free tier
    max_containers=1,
)
@modal.asgi_app()
def fastapi_app():
    """Serve the unchanged glc_v1 FastAPI app."""
    import os

    # The gateway writes its databases and install token here on startup, so the
    # folder must exist on the mounted Volume before the app's lifespan runs.
    os.makedirs("/data/glc", exist_ok=True)
    # Finding A6: keep every SQLite database on the Volume, not the throwaway
    # container fs. The audit/pairing/gateway stores honour these env vars;
    # without them they would fall back to ~/.glc (lost on restart).
    os.environ.setdefault("GLC_AUDIT_DB", "/data/glc/audit.sqlite")
    os.environ.setdefault("GLC_PAIRING_DB", "/data/glc/pairings.sqlite")
    os.environ.setdefault("GLC_GATEWAY_DB", "/data/glc/gateway.sqlite")

    from glc.main import app as web  # the real glc_v1 app, imported as-is
    return web
