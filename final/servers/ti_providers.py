"""
Threat-intel providers for Sentry Analyst, following the MSTIC (msticpy) TI-provider pattern:

  * Each source (VirusTotal, AbuseIPDB, Shodan) is a TIProvider subclass that
    declares which IOC types it supports and which env var holds its API key.
  * Every lookup returns the same normalized LookupResult with a Severity, so
    the orchestrator can combine sources without knowing their raw formats.
  * A provider whose key is missing reports "not_configured" instead of failing.

Security: API keys are read from the environment at call time and are never
included in results, error messages, or logs.
"""

from __future__ import annotations

import ipaddress
import os
import time
from abc import ABC, abstractmethod
from base64 import urlsafe_b64encode
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any
from urllib.parse import quote

import httpx

CACHE_TTL_SECONDS = 15 * 60  # reuse recent answers; the VirusTotal free tier allows 4 requests/minute


class Severity(IntEnum):
    """Normalized severity, modeled on msticpy's TISeverity."""

    UNKNOWN = -1
    INFORMATION = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class LookupResult:
    """One provider's normalized answer about one IOC."""

    provider: str
    ioc: str
    ioc_type: str
    status: str  # ok | not_found | not_configured | error
    severity: Severity = Severity.UNKNOWN
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    reference: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "checked": f"{self.ioc_type} {self.ioc}",
            "status": self.status,
            "severity": self.severity.label,
            "summary": self.summary,
            "details": self.details,
            "reference": self.reference,
        }


class NotFound(Exception):
    """The provider has no record of the IOC."""


class ProviderError(Exception):
    """A failure whose message is safe to show (never contains a key or a request URL)."""


class MembershipRequired(ProviderError):
    """The key is valid but the account's plan does not include this endpoint."""


def _compact(d: dict[str, Any]) -> dict[str, Any]:
    """Drop empty values so results stay short."""
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def _iso(ts: Any) -> str | None:
    """Unix timestamp -> ISO 8601 (UTC)."""
    if isinstance(ts, (int, float)) and ts > 0:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    return None


class TIProvider(ABC):
    name: str
    env_var: str
    supported_types: frozenset[str]

    def __init__(self) -> None:
        self._cache: dict[tuple[str, str], tuple[float, LookupResult]] = {}

    def supports(self, ioc_type: str) -> bool:
        return ioc_type in self.supported_types

    @property
    def is_configured(self) -> bool:
        return bool(os.getenv(self.env_var))

    def _api_key(self) -> str:
        return os.environ[self.env_var]

    async def lookup(self, client: httpx.AsyncClient, ioc: str, ioc_type: str) -> LookupResult:
        """Query this provider and always return a LookupResult (never raises)."""

        def result(status: str, summary: str) -> LookupResult:
            return LookupResult(self.name, ioc, ioc_type, status, summary=summary)

        if not self.is_configured:
            return result("not_configured", f"{self.name} skipped: {self.env_var} is not set in .env")

        cache_key = (ioc_type, ioc)
        cached = self._cache.get(cache_key)
        if cached and cached[0] > time.monotonic():
            return cached[1]

        try:
            res = await self._query(client, ioc, ioc_type)
        except NotFound:
            res = result("not_found", f"{self.name} has no record of this {ioc_type}")
        except ProviderError as exc:
            return result("error", f"{self.name} error: {exc}")
        except httpx.TimeoutException:
            return result("error", f"{self.name} error: request timed out")
        except httpx.HTTPError:
            # Deliberately not including str(exc): it can contain the request URL.
            return result("error", f"{self.name} error: network problem reaching the API")
        except (KeyError, TypeError, ValueError):
            return result("error", f"{self.name} error: unexpected response format")

        self._cache[cache_key] = (time.monotonic() + CACHE_TTL_SECONDS, res)
        return res

    async def _get_json(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        resp = await client.get(url, headers=headers, params=params)
        status = resp.status_code
        if status == 404:
            raise NotFound
        if status == 403 and "membership" in resp.text.lower():
            raise MembershipRequired("this lookup requires a paid plan")
        if status in (401, 403):
            raise ProviderError(
                f"access denied (HTTP {status}); check {self.env_var} and that your plan includes this lookup"
            )
        if status == 429:
            raise ProviderError("rate limit or quota exceeded; try again shortly")
        if status >= 400:
            raise ProviderError(f"HTTP {status}")
        return resp.json()

    @abstractmethod
    async def _query(self, client: httpx.AsyncClient, ioc: str, ioc_type: str) -> LookupResult:
        """Call the API and normalize the answer. Raise NotFound / ProviderError on failure."""


# ---------------------------------------------------------------------------
# VirusTotal (API v3): multi-engine reputation for IPs, domains, URLs and files
# ---------------------------------------------------------------------------

# Engines flagging "malicious". A single engine is common noise (e.g. 8.8.8.8 gets 1/92),
# so one hit only counts as LOW.
VT_HIGH_MALICIOUS = 5
VT_MEDIUM_MALICIOUS = 2


class VirusTotalProvider(TIProvider):
    name = "VirusTotal"
    env_var = "VIRUSTOTAL_API_KEY"
    supported_types = frozenset({"ip", "domain", "url", "hash"})
    BASE = "https://www.virustotal.com/api/v3"
    GUI = "https://www.virustotal.com/gui"

    async def _query(self, client: httpx.AsyncClient, ioc: str, ioc_type: str) -> LookupResult:
        if ioc_type == "ip":
            path, ref = f"ip_addresses/{ioc}", f"{self.GUI}/ip-address/{ioc}"
        elif ioc_type == "domain":
            path, ref = f"domains/{ioc}", f"{self.GUI}/domain/{ioc}"
        elif ioc_type == "hash":
            path, ref = f"files/{ioc}", f"{self.GUI}/file/{ioc}"
        else:  # url: VT identifies URLs by unpadded url-safe base64
            url_id = urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
            path, ref = f"urls/{url_id}", f"{self.GUI}/search/{quote(ioc, safe='')}"

        data = await self._get_json(client, f"{self.BASE}/{path}", headers={"x-apikey": self._api_key()})
        attrs = data["data"]["attributes"]

        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(v for v in stats.values() if isinstance(v, int))

        if total == 0:
            severity = Severity.UNKNOWN
            summary = "known to VirusTotal but not yet scanned by any engine"
        else:
            if malicious >= VT_HIGH_MALICIOUS:
                severity = Severity.HIGH
            elif malicious >= VT_MEDIUM_MALICIOUS:
                severity = Severity.MEDIUM
            elif malicious >= 1 or suspicious >= 1:
                severity = Severity.LOW
            else:
                severity = Severity.INFORMATION
            summary = f"{malicious}/{total} engines flag it as malicious, {suspicious} as suspicious"

        flagged_by = [
            f"{engine}: {r.get('result') or r.get('category')}"
            for engine, r in (attrs.get("last_analysis_results") or {}).items()
            if r.get("category") in ("malicious", "suspicious")
        ][:5]

        details: dict[str, Any] = {
            "reputation": attrs.get("reputation"),
            "last_analysis": _iso(attrs.get("last_analysis_date")),
            "flagged_by": flagged_by,
            "tags": (attrs.get("tags") or [])[:10],
        }
        if ioc_type == "ip":
            details.update(country=attrs.get("country"), as_owner=attrs.get("as_owner"), network=attrs.get("network"))
        elif ioc_type == "domain":
            details.update(
                registrar=attrs.get("registrar"),
                created=_iso(attrs.get("creation_date")),
                categories=sorted(set((attrs.get("categories") or {}).values()))[:5],
            )
        elif ioc_type == "hash":
            threat = attrs.get("popular_threat_classification") or {}
            details.update(
                name=attrs.get("meaningful_name"),
                file_type=attrs.get("type_description"),
                size_bytes=attrs.get("size"),
                sha256=attrs.get("sha256"),
                threat_label=threat.get("suggested_threat_label"),
            )
        else:
            details.update(final_url=attrs.get("last_final_url"), page_title=attrs.get("title"))

        return LookupResult(self.name, ioc, ioc_type, "ok", severity, summary, _compact(details), ref)


# ---------------------------------------------------------------------------
# AbuseIPDB (API v2): crowd-sourced abuse reports for IP addresses
# ---------------------------------------------------------------------------

ABUSE_MAX_AGE_DAYS = 90


class AbuseIPDBProvider(TIProvider):
    name = "AbuseIPDB"
    env_var = "ABUSEIPDB_API_KEY"
    supported_types = frozenset({"ip"})
    URL = "https://api.abuseipdb.com/api/v2/check"

    async def _query(self, client: httpx.AsyncClient, ioc: str, ioc_type: str) -> LookupResult:
        payload = await self._get_json(
            client,
            self.URL,
            headers={"Key": self._api_key(), "Accept": "application/json"},
            params={"ipAddress": ioc, "maxAgeInDays": ABUSE_MAX_AGE_DAYS},
        )
        d = payload["data"]
        score = int(d.get("abuseConfidenceScore") or 0)
        reports = int(d.get("totalReports") or 0)

        if d.get("isWhitelisted"):
            severity = Severity.INFORMATION
        elif score >= 75:
            severity = Severity.HIGH
        elif score >= 25:
            severity = Severity.MEDIUM
        elif score > 0 or reports > 0:
            severity = Severity.LOW
        else:
            severity = Severity.INFORMATION

        summary = (
            f"abuse confidence {score}%, {reports} reports from "
            f"{d.get('numDistinctUsers', 0)} users in the last {ABUSE_MAX_AGE_DAYS} days"
        )
        details = {
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "domain": d.get("domain"),
            "usage_type": d.get("usageType"),
            "is_tor": d.get("isTor") or None,
            "whitelisted": d.get("isWhitelisted") or None,
            "last_reported": d.get("lastReportedAt"),
        }
        return LookupResult(
            self.name, ioc, ioc_type, "ok", severity, summary, _compact(details),
            f"https://www.abuseipdb.com/check/{ioc}",
        )


# ---------------------------------------------------------------------------
# Shodan: internet exposure (open ports, known CVEs) for IPs and domains
# ---------------------------------------------------------------------------

SHODAN_HIGH_TAGS = {"malware", "c2", "compromised", "botnet"}
DOH_URL = "https://dns.google/resolve"
INTERNETDB_URL = "https://internetdb.shodan.io"


class ShodanProvider(TIProvider):
    name = "Shodan"
    env_var = "SHODAN_API_KEY"
    supported_types = frozenset({"ip", "domain"})
    BASE = "https://api.shodan.io"

    async def _query(self, client: httpx.AsyncClient, ioc: str, ioc_type: str) -> LookupResult:
        ip = ioc
        if ioc_type == "domain":
            ip = await self._resolve(client, ioc)

        # Shodan only accepts the key as a query parameter. It stays inside httpx:
        # errors never echo the URL and the server silences httpx's request logging.
        try:
            host = await self._get_json(client, f"{self.BASE}/shodan/host/{ip}", params={"key": self._api_key()})
            data_source = "Shodan host API"
        except MembershipRequired:
            # Free ("oss") keys can only query a few well-known IPs. InternetDB is Shodan's
            # free, keyless dataset with the same core fields (ports, CVEs, tags, hostnames).
            host = await self._get_json(client, f"{INTERNETDB_URL}/{ip}")
            data_source = "Shodan InternetDB (free tier)"

        ports = sorted(set(host.get("ports") or []))
        vulns = host.get("vulns") or []
        vulns = sorted(vulns.keys() if isinstance(vulns, dict) else vulns)
        tags = host.get("tags") or []

        # Shodan measures exposure, not reputation: CVEs mean "vulnerable", not "malicious",
        # so they only raise severity to LOW. Threat tags (malware, c2, ...) are HIGH.
        if SHODAN_HIGH_TAGS.intersection(t.lower() for t in tags):
            severity = Severity.HIGH
        elif vulns:
            severity = Severity.LOW
        else:
            severity = Severity.INFORMATION

        prefix = f"resolves to {ip}; " if ioc_type == "domain" else ""
        summary = f"{prefix}{len(ports)} open ports, {len(vulns)} known CVEs"
        if tags:
            summary += f", tagged {', '.join(tags)}"

        details = {
            "resolved_ip": ip if ioc_type == "domain" else None,
            "open_ports": ports[:20],
            "cves": vulns[:10],
            "tags": tags,
            "org": host.get("org"),
            "isp": host.get("isp"),
            "os": host.get("os"),
            "country": host.get("country_name"),
            "hostnames": (host.get("hostnames") or [])[:5],
            "last_update": host.get("last_update"),
            "data_source": data_source,
        }
        return LookupResult(
            self.name, ioc, ioc_type, "ok", severity, summary, _compact(details),
            f"https://www.shodan.io/host/{ip}",
        )

    @staticmethod
    async def _resolve(client: httpx.AsyncClient, domain: str) -> str:
        """
        Resolve a domain to its first public IPv4 address via Google DNS-over-HTTPS.
        Shodan's own /dns/resolve needs a paid plan, and DoH keeps lookups of
        possibly malicious domains off the analyst's local DNS resolver.
        """
        resp = await client.get(DOH_URL, params={"name": domain, "type": "A"})
        if resp.status_code >= 400:
            raise ProviderError(f"could not resolve {domain} (DNS HTTP {resp.status_code})")
        for answer in resp.json().get("Answer") or []:
            if answer.get("type") == 1:  # A record (skip CNAMEs)
                try:
                    if ipaddress.ip_address(answer["data"]).is_global:
                        return answer["data"]
                except ValueError:
                    continue
        raise NotFound
