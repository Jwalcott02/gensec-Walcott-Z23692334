"""
Sentry Analyst - local mock credential vault (Stage 4).

A minimal stand-in for a real credential store (AWS IAM access keys, AWS Secrets
Manager, HashiCorp Vault, a SaaS provider's API-key console). It keeps an
in-memory {service_name: current_api_key} map and exposes:

  GET  /vault/data/{service}    protected resource; needs X-API-Key == the service's
                                current key, else 401
  POST /vault/issue/{service}   admin: generate + store a new random key, return it
  POST /vault/revoke/{service}  admin: invalidate the service's current key
  GET  /health                  liveness check

Admin endpoints need an X-Admin-Token header matching VAULT_ADMIN_TOKEN, like a real
provider needs credentials before it will mint or revoke keys. The token comes from
final/.env or the environment; the service keys are generated at runtime and live
only in memory. Nothing secret is stored in source.

Run:  uv run mock_services/vault_api.py      (listens on 127.0.0.1:8001)
"""

from __future__ import annotations

import os
import re
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

HOST = "127.0.0.1"  # local only
PORT = int(os.getenv("VAULT_PORT", "8001"))
_SERVICE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

app = FastAPI(title="Sentry Analyst mock vault", version="1.0")

_keys: dict[str, str] = {}  # service -> current API key (runtime only)
_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check_service(service: str) -> None:
    if not _SERVICE_NAME.match(service):
        raise HTTPException(status_code=400, detail="service name must be 1-64 chars of letters, digits, . _ -")


def _require_admin(token: str | None) -> None:
    expected = os.getenv("VAULT_ADMIN_TOKEN", "")
    if not expected or not token or not secrets.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="admin token missing or invalid")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "services": len(_keys)}


@app.get("/vault/data/{service}")
def read_data(service: str, x_api_key: str | None = Header(default=None)) -> dict:
    _check_service(service)
    with _lock:
        current = _keys.get(service)
    if not current or not x_api_key or not secrets.compare_digest(x_api_key, current):
        raise HTTPException(status_code=401, detail="invalid or revoked API key")
    return {"service": service, "data": f"protected data for {service}", "accessed_at": _now()}


@app.post("/vault/issue/{service}")
def issue_key(service: str, x_admin_token: str | None = Header(default=None)) -> dict:
    _check_service(service)
    _require_admin(x_admin_token)
    key = "vk_" + secrets.token_urlsafe(24)
    with _lock:
        _keys[service] = key
    return {"service": service, "api_key": key, "issued_at": _now()}


@app.post("/vault/revoke/{service}")
def revoke_key(service: str, x_admin_token: str | None = Header(default=None)) -> dict:
    _check_service(service)
    _require_admin(x_admin_token)
    with _lock:
        existed = _keys.pop(service, None) is not None
    return {"service": service, "revoked": existed, "revoked_at": _now()}


if __name__ == "__main__":
    if not os.getenv("VAULT_ADMIN_TOKEN"):
        sys.exit("VAULT_ADMIN_TOKEN is not set. Add it to final/.env (any long random string).")
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
