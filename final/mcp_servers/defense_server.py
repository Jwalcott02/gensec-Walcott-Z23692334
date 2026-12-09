"""
Sentry Analyst - defense / response MCP server (Stage 4).

Tools:
  check_credential_exposure(password)   HaveIBeenPwned Pwned Passwords breach count
  rotate_api_key(service_name)          real revoke + issue against the vault, then proves
                                        the old key now gets 401 and the new key works
  check_and_respond(password, service)  if the password is breached, rotate automatically

Privacy: only the first 5 hex characters of the password's SHA-1 hash are sent to
HIBP (k-anonymity range API, with response padding). This server never echoes the
password back or logs it. (In the chat app, the password the user types does go to
the LLM provider as part of the conversation; see the README.)

Keys: HIBP needs none. The vault admin token comes from VAULT_ADMIN_TOKEN in
final/.env or the environment. Issued service keys are runtime data, shown only
in masked form.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

import httpx
from dotenv import load_dotenv
from mcp.server.mcpserver import MCPServer

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

for _noisy in ("httpx", "httpcore"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
VAULT_URL = os.getenv("VAULT_URL", "http://127.0.0.1:8001").rstrip("/")
HTTP_TIMEOUT = 15.0

mcp = MCPServer("sentry-defense")

# The key this app currently holds for each service, as a real client would keep in
# its config or secret store. Runtime memory only; never written to disk.
_current_keys: dict[str, str] = {}


def _mask(key: str) -> str:
    return f"{key[:6]}...{key[-4:]}" if len(key) > 12 else "***"


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------
# HaveIBeenPwned
# ---------------------------------------------------------------------------

async def _pwned_count(password: str) -> tuple[int, str]:
    """Return (breach count, hash prefix sent). Raises httpx errors on failure."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        resp = await client.get(
            HIBP_RANGE_URL.format(prefix=prefix),
            headers={"Add-Padding": "true", "User-Agent": "sentry-analyst"},
        )
        resp.raise_for_status()
    for line in resp.text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count.strip() or 0), prefix  # padding rows have count 0
    return 0, prefix


async def _exposure_report(password: str) -> tuple[int | None, str]:
    if not password:
        return None, "No password given."
    try:
        count, prefix = await _pwned_count(password)
    except httpx.HTTPError as exc:
        return None, f"Could not reach HaveIBeenPwned ({type(exc).__name__}); exposure unknown."
    privacy = (f"Privacy: only the SHA-1 prefix {prefix} was sent to HIBP (k-anonymity); "
               "neither the password nor its full hash was sent.")
    if count:
        verdict = (f"BREACHED: this password appears {count:,} times in known data breaches "
                   "(HaveIBeenPwned Pwned Passwords). Treat it as compromised and stop using it.")
    else:
        verdict = ("NOT FOUND: this password does not appear in HaveIBeenPwned's breach corpus. "
                   "That is not proof it is strong, only that it is not publicly leaked.")
    return count, f"{verdict}\n{privacy}"


# ---------------------------------------------------------------------------
# Vault rotation
# ---------------------------------------------------------------------------

def _admin_headers() -> dict[str, str]:
    return {"X-Admin-Token": os.getenv("VAULT_ADMIN_TOKEN", "")}


async def _rotate(service: str) -> str:
    if not os.getenv("VAULT_ADMIN_TOKEN"):
        return "Rotation unavailable: VAULT_ADMIN_TOKEN is not set in final/.env."

    lines = [f"KEY ROTATION: {service}  (vault {VAULT_URL})"]
    async with httpx.AsyncClient(base_url=VAULT_URL, timeout=HTTP_TIMEOUT) as vault:
        try:
            await vault.get("/health")
        except httpx.HTTPError:
            return (f"Rotation failed: the vault at {VAULT_URL} is not reachable. "
                    "Start it with: uv run mock_services/vault_api.py")

        async def issue() -> str | None:
            r = await vault.post(f"/vault/issue/{service}", headers=_admin_headers())
            if r.status_code != 200:
                lines.append(f"  issue -> HTTP {r.status_code}: {r.json().get('detail', '')}")
                return None
            return r.json()["api_key"]

        async def probe(key: str) -> int:
            return (await vault.get(f"/vault/data/{service}", headers={"X-API-Key": key})).status_code

        try:
            old = _current_keys.get(service)
            if old is None:
                # Nothing on record for this service yet: provision one so the rotation can
                # be demonstrated end to end (old key works -> rotate -> old key fails).
                old = await issue()
                if old is None:
                    return "\n".join(lines + ["Result: FAILED (could not provision a starting key)."])
                lines.append(f"  0. No key on record for '{service}' this session; provisioned a starting key "
                             f"{_mask(old)} (fp {_fingerprint(old)}).")

            before = await probe(old)
            lines.append(f"  1. Old key {_mask(old)} (fp {_fingerprint(old)}) before rotation: "
                         f"GET /vault/data/{service} -> HTTP {before}")

            r = await vault.post(f"/vault/revoke/{service}", headers=_admin_headers())
            lines.append(f"  2. POST /vault/revoke/{service} -> HTTP {r.status_code}"
                         + (" (revoked)" if r.status_code == 200 and r.json().get("revoked") else ""))
            if r.status_code != 200:
                return "\n".join(lines + ["Result: FAILED at revoke; old key is still active."])

            new = await issue()
            if new is None:
                return "\n".join(lines + ["Result: FAILED at issue; the service currently has NO valid key."])
            _current_keys[service] = new
            lines.append(f"  3. POST /vault/issue/{service} -> HTTP 200, new key {_mask(new)} "
                         f"(fp {_fingerprint(new)})")

            old_after = await probe(old)
            new_after = await probe(new)
            lines.append(f"  4. Old key after rotation: GET /vault/data/{service} -> HTTP {old_after}"
                         + (" (rejected, as expected)" if old_after == 401 else " (STILL ACCEPTED!)"))
            lines.append(f"  5. New key after rotation: GET /vault/data/{service} -> HTTP {new_after}"
                         + (" (accepted)" if new_after == 200 else " (REJECTED!)"))
        except httpx.HTTPError as exc:
            return "\n".join(lines + [f"Result: FAILED, vault request error ({type(exc).__name__})."])

    ok = old_after == 401 and new_after == 200
    lines.append("Result: ROTATION VERIFIED. The old key no longer authenticates and the new key does."
                 if ok else "Result: ROTATION NOT VERIFIED; see the steps above.")
    lines.append("(Keys are shown masked with a SHA-256 fingerprint; full keys are never put in chat or logs.)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def check_credential_exposure(password: str) -> str:
    """
    Check whether a password appears in known data breaches using the free HaveIBeenPwned
    Pwned Passwords range API. Returns the breach count. Only the first 5 characters of
    the password's SHA-1 hash are sent (k-anonymity); the password is never echoed back.
    """
    return (await _exposure_report(password))[1]


@mcp.tool()
async def rotate_api_key(service_name: str) -> str:
    """
    Rotate a service's API key in the credential vault for real: revoke the current key,
    issue a new one, then verify with live requests that the old key now gets HTTP 401
    and the new key works. Returns the step-by-step result with the new key masked.
    """
    return await _rotate(service_name.strip())


@mcp.tool()
async def check_and_respond(password: str, service_name: str) -> str:
    """
    Incident response in one step: check the password against HaveIBeenPwned and, if it
    has been breached, automatically rotate the given service's API key in the vault.
    Reports both results together.
    """
    count, exposure = await _exposure_report(password)
    parts = ["CREDENTIAL EXPOSURE CHECK", exposure, ""]
    if count is None:
        parts.append(f"No automatic action for '{service_name}': exposure could not be determined.")
    elif count > 0:
        parts.append(f"Breached password detected -> rotating the '{service_name}' API key automatically.\n")
        parts.append(await _rotate(service_name.strip()))
    else:
        parts.append(f"No rotation needed for '{service_name}': the password was not found in breaches.")
    return "\n".join(parts)


if __name__ == "__main__":
    mcp.run()  # stdio transport
