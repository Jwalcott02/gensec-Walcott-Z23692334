"""
Sentry Analyst - threat-intel MCP server (Stage 1).

Takes an IOC (IP, domain, URL, file hash, or email), auto-detects its type,
fans out to VirusTotal, AbuseIPDB and Shodan in parallel, and returns ONE
consolidated verdict instead of three raw API responses.

Tools:
  lookup_ioc(ioc)          auto-detects the type (main entry point)
  lookup_ip(ip_address)    VirusTotal IP report + AbuseIPDB check + Shodan host
  lookup_domain(domain)    VirusTotal domain report (+ Shodan exposure)
  lookup_hash(file_hash)   VirusTotal file report (MD5 / SHA1 / SHA256)

API keys come only from final/.env (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY,
SHODAN_API_KEY) and are never returned or logged.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from mcp.server.mcpserver import MCPServer

from ti_providers import (
    AbuseIPDBProvider,
    LookupResult,
    Severity,
    ShodanProvider,
    TIProvider,
    VirusTotalProvider,
)

# The MCP client starts this process with a minimal environment, so load keys here.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

# httpx logs full request URLs at INFO, and Shodan's key travels in the URL.
for _noisy in ("httpx", "httpcore"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

HTTP_TIMEOUT_SECONDS = 20.0
PROVIDERS: list[TIProvider] = [VirusTotalProvider(), AbuseIPDBProvider(), ShodanProvider()]

mcp = MCPServer("sentry-threat-intel")


# ---------------------------------------------------------------------------
# IOC detection and normalization
# ---------------------------------------------------------------------------

_DEFANG = [("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@")]
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^([^@\s/:]+)@([^@\s/:]+)$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
_HASH_KIND = {32: "MD5", 40: "SHA1", 64: "SHA256"}


def refang(raw: str) -> str:
    """Undo common defanging: hxxp://evil[.]com -> http://evil.com"""
    s = raw.strip().strip("'\"<>`")
    for old, new in _DEFANG:
        s = re.sub(re.escape(old), new, s, flags=re.IGNORECASE)
    return re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)


def normalize_domain(value: str) -> str:
    d = value.strip().rstrip(".").lower()
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"'{value}' is not a valid domain name") from exc
    if not _DOMAIN_RE.match(d):
        raise ValueError(f"'{value}' is not a valid domain name")
    return d


def host_of(url: str) -> tuple[str, str]:
    """Return (type, value) for a URL's host: ('ip', ...) or ('domain', ...)."""
    host = urlsplit(url).hostname
    if not host:
        raise ValueError(f"'{url}' has no host")
    try:
        return "ip", str(ipaddress.ip_address(host))
    except ValueError:
        return "domain", normalize_domain(host)


def detect_ioc(raw: str) -> tuple[str, str]:
    """Return (ioc_type, normalized_value). ioc_type is ip | domain | url | hash | email."""
    s = refang(raw)
    if not s:
        raise ValueError("No indicator was provided.")

    if "://" in s:
        host_of(s)  # validates
        return "url", s

    if m := _EMAIL_RE.match(s):
        return "email", f"{m.group(1)}@{normalize_domain(m.group(2))}"

    try:
        return "ip", str(ipaddress.ip_address(s))
    except ValueError:
        pass

    if _HASH_RE.match(s):
        return "hash", s.lower()

    if "/" in s:  # e.g. evil.com/login.php
        url = "http://" + s
        host_of(url)
        return "url", url

    try:
        return "domain", normalize_domain(s)
    except ValueError:
        raise ValueError(
            f"Could not recognize '{raw}' as an IP address, domain, URL, file hash (MD5/SHA1/SHA256), "
            "or email address."
        ) from None


def derived_ioc(ioc_type: str, ioc: str) -> tuple[str, str] | None:
    """A related IOC that providers can check when they don't support the original type."""
    if ioc_type == "url":
        return host_of(ioc)
    if ioc_type == "email":
        return "domain", ioc.split("@", 1)[1]
    return None


def is_public_ip(value: str) -> bool:
    return ipaddress.ip_address(value).is_global


# ---------------------------------------------------------------------------
# Orchestration: fan out, then consolidate into one verdict
# ---------------------------------------------------------------------------

VERDICTS = {
    Severity.HIGH: "malicious",
    Severity.MEDIUM: "suspicious",
    Severity.LOW: "low risk",
    Severity.INFORMATION: "no known threat",
    Severity.UNKNOWN: "unknown",
}


async def investigate(ioc_type: str, ioc: str, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    """Query every provider that can say something about this IOC, then consolidate."""
    if ioc_type == "ip" and not is_public_ip(ioc):
        return {
            "ioc": ioc,
            "ioc_type": ioc_type,
            "verdict": "not applicable",
            "severity": Severity.INFORMATION.label,
            "confidence": "high",
            "headline": f"{ioc} is a private/reserved address; public threat-intel sources have no data on it.",
            "sources": [],
            "notes": ["Investigate internal addresses with internal logs instead."],
        }

    derived = derived_ioc(ioc_type, ioc)
    notes: list[str] = []
    targets: list[tuple[TIProvider, str, str]] = []
    for provider in PROVIDERS:
        if provider.supports(ioc_type):
            target_type, target = ioc_type, ioc
        elif derived and provider.supports(derived[0]):
            target_type, target = derived
        else:
            continue
        if target_type == "ip" and not is_public_ip(target):
            notes.append(f"{provider.name} skipped: {target} is a private/reserved address")
            continue
        targets.append((provider, target, target_type))

    if derived:
        notes.append(f"Also checked the {derived[0]} {derived[1]} extracted from the {ioc_type}.")
    if ioc_type == "hash":
        notes.append(f"Hash type: {_HASH_KIND[len(ioc)]}. Only VirusTotal covers file hashes.")

    async def run(c: httpx.AsyncClient) -> list[LookupResult]:
        return list(await asyncio.gather(*(p.lookup(c, t, tt) for p, t, tt in targets)))

    if client is None:
        async with httpx.AsyncClient(
            timeout=HTTP_TIMEOUT_SECONDS, headers={"User-Agent": "sentry-analyst"}
        ) as owned:
            results = await run(owned)
    else:
        results = await run(client)

    return consolidate(ioc_type, ioc, results, notes)


def consolidate(ioc_type: str, ioc: str, results: list[LookupResult], notes: list[str]) -> dict[str, Any]:
    scored = [r for r in results if r.status == "ok" and r.severity is not Severity.UNKNOWN]
    overall = max((r.severity for r in scored), default=Severity.UNKNOWN)
    flagged = [r.provider for r in scored if r.severity >= Severity.MEDIUM]

    if not scored:
        confidence = "none"
    elif len(scored) == 1:
        confidence = "low"  # single source
    elif len(flagged) in (0, len(scored)):
        confidence = "high"  # all sources agree
    else:
        confidence = "medium"  # sources disagree

    verdict = VERDICTS[overall]
    if scored:
        headline = f"{ioc}: {verdict.upper()} ({len(flagged)} of {len(scored)} sources with data flag it"
        headline += f": {', '.join(flagged)})" if flagged else ")"
    else:
        headline = f"No source returned usable data for {ioc}"

    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "verdict": verdict,
        "severity": overall.label,
        "confidence": confidence,
        "headline": headline,
        "sources": [r.to_dict() for r in results],
        "notes": notes,
    }


async def _lookup(value: str, expected: str | None = None) -> dict[str, Any]:
    try:
        ioc_type, ioc = detect_ioc(value)
    except ValueError as exc:
        return {"error": str(exc)}
    result = await investigate(ioc_type, ioc)
    if expected and ioc_type != expected:
        result.setdefault("notes", []).insert(
            0, f"Input looked like a {ioc_type}, not a {expected}, so it was checked as a {ioc_type}."
        )
    return result


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def lookup_ioc(ioc: str) -> dict[str, Any]:
    """
    Investigate any indicator of compromise and return one consolidated verdict.
    Auto-detects the type: IP address, domain, URL, file hash (MD5/SHA1/SHA256),
    or email address. Defanged input like hxxp://evil[.]com is accepted.
    Checks VirusTotal, AbuseIPDB and Shodan as applicable.
    """
    return await _lookup(ioc)


@mcp.tool()
async def lookup_ip(ip_address: str) -> dict[str, Any]:
    """Check an IP address against VirusTotal, AbuseIPDB and Shodan; returns one consolidated verdict."""
    return await _lookup(ip_address, expected="ip")


@mcp.tool()
async def lookup_domain(domain: str) -> dict[str, Any]:
    """Check a domain's VirusTotal reputation (plus Shodan exposure); returns one consolidated verdict."""
    return await _lookup(domain, expected="domain")


@mcp.tool()
async def lookup_hash(file_hash: str) -> dict[str, Any]:
    """Check a file hash (MD5, SHA1 or SHA256) against VirusTotal; returns one consolidated verdict."""
    return await _lookup(file_hash, expected="hash")


if __name__ == "__main__":
    mcp.run()  # stdio transport
