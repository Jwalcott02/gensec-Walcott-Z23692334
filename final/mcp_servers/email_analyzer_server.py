"""
Sentry Analyst - email phishing header analyzer MCP server (Stage 5).

Exposes one tool, analyze_eml(eml_path), which parses a .eml file with Python's
built-in email library and checks:

  * Authentication-Results: the spf=, dkim= and dmarc= verdicts
  * From vs Reply-To: an absent Reply-To is normal; present and pointing somewhere
    else (especially another domain) is a classic phishing tell
  * Sender domain age via WHOIS (python-whois): under 30 days old is suspicious;
    no WHOIS record at all is suspicious; WHOIS failures give "domain age unknown"

It returns one plain-text report with a LOW / MEDIUM / HIGH suspicion verdict and
the specific reasons. No API keys are needed.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path

from mcp.server.mcpserver import MCPServer

FINAL_DIR = Path(__file__).resolve().parents[1]
NEW_DOMAIN_DAYS = 30
WHOIS_TIMEOUT_SECONDS = 15
MAX_EML_BYTES = 25 * 1024 * 1024

# Score thresholds for the final verdict.
HIGH_AT = 5
MEDIUM_AT = 2

# Multi-part public suffixes, so "mail.example.co.uk" -> "example.co.uk" for WHOIS.
_TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.in",
    "com.br", "com.mx", "com.cn", "com.tr", "co.za", "com.sg", "com.hk",
}

mcp = MCPServer("sentry-email-analyzer")


@dataclass
class Assessment:
    score: int = 0
    reasons: list[str] = field(default_factory=list)  # things that raised suspicion
    passes: list[str] = field(default_factory=list)  # reassuring findings

    def flag(self, points: int, reason: str) -> None:
        self.score += points
        self.reasons.append(f"(+{points}) {reason}")


# ---------------------------------------------------------------------------
# Header checks
# ---------------------------------------------------------------------------

_AUTH_VERDICT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_AUTH_POINTS = {  # how much each non-pass result adds, per mechanism
    "dmarc": {"fail": 3, "softfail": 2, "none": 1, "temperror": 1, "permerror": 1},
    "spf": {"fail": 2, "softfail": 1, "neutral": 1, "none": 1, "temperror": 1, "permerror": 1},
    "dkim": {"fail": 2, "neutral": 1, "none": 1, "policy": 1, "temperror": 1, "permerror": 1},
}


def check_auth(msg, a: Assessment) -> dict[str, str]:
    headers = msg.get_all("Authentication-Results") or []
    if not headers:
        a.flag(1, "No Authentication-Results header, so SPF/DKIM/DMARC cannot be verified.")
        return {}
    # The top-most header is added by the receiving server; lower ones could be forged by the sender.
    verdicts: dict[str, str] = {}
    for mech, result in _AUTH_VERDICT.findall(str(headers[0])):
        verdicts.setdefault(mech.lower(), result.lower())
    for mech in ("spf", "dkim", "dmarc"):
        result = verdicts.get(mech)
        if result is None:
            a.flag(1, f"{mech.upper()} result missing from Authentication-Results.")
        elif result == "pass":
            a.passes.append(f"{mech.upper()}=pass")
        else:
            a.flag(_AUTH_POINTS[mech].get(result, 1), f"{mech.upper()}={result}")
    return verdicts


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(".") if "@" in address else ""


def check_reply_to(msg, a: Assessment) -> tuple[str, str]:
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to_raw = msg.get("Reply-To")
    from_addr = from_addr.lower()

    # Display-name spoofing: "support@bank.com" <attacker@evil.example>
    embedded = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", from_name or "")
    if embedded and embedded.group(0).lower() != from_addr:
        a.flag(2, f"From display name shows a different address ({embedded.group(0)}) than the real sender.")

    if not reply_to_raw:
        a.passes.append("No Reply-To header (replies go to the From address, which is normal).")
        return from_addr, "(absent)"

    reply_addrs = [addr.lower() for _, addr in getaddresses([str(reply_to_raw)]) if addr]
    reply_display = ", ".join(reply_addrs) or str(reply_to_raw)
    if not reply_addrs or reply_addrs == [from_addr]:
        a.passes.append("Reply-To matches From.")
    elif all(_domain_of(r) == _domain_of(from_addr) for r in reply_addrs):
        a.flag(1, f"Reply-To ({reply_display}) differs from From ({from_addr}) but is on the same domain.")
    else:
        a.flag(3, f"Reply-To ({reply_display}) points to a different domain than From ({from_addr}): "
                  "replies would go to someone other than the apparent sender.")
    return from_addr, reply_display


# ---------------------------------------------------------------------------
# Domain age (WHOIS)
# ---------------------------------------------------------------------------

def registrable_domain(domain: str) -> str:
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _earliest(value) -> datetime | None:
    """python-whois returns a datetime, a list of them, a string, or None."""
    values = value if isinstance(value, list) else [value]
    dates = []
    for v in values:
        if isinstance(v, str):
            try:
                v = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
        if isinstance(v, datetime):
            dates.append(v if v.tzinfo else v.replace(tzinfo=timezone.utc))
    return min(dates) if dates else None


def _whois_lookup(domain: str):
    import whois  # python-whois

    return whois.whois(domain)


async def check_domain_age(domain: str, a: Assessment) -> str:
    """Return a one-line description of the domain's age. Never raises."""
    try:
        record = await asyncio.wait_for(asyncio.to_thread(_whois_lookup, domain), timeout=WHOIS_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        return "domain age unknown (WHOIS lookup timed out)"
    except Exception as exc:
        if type(exc).__name__ == "WhoisDomainNotFoundError":
            a.flag(3, f"Sender domain {domain} has no WHOIS registration record; it may not exist or was "
                      "set up only to send this mail.")
            return "no WHOIS registration record found"
        return f"domain age unknown (WHOIS lookup failed: {type(exc).__name__})"

    created = _earliest(getattr(record, "creation_date", None))
    if created is None:
        return "domain age unknown (registry did not report a creation date)"
    age_days = (datetime.now(timezone.utc) - created).days
    when = f"registered {created.date().isoformat()} ({age_days:,} days ago)"
    if age_days < NEW_DOMAIN_DAYS:
        a.flag(3, f"Sender domain {domain} was registered only {age_days} days ago "
                  f"(under {NEW_DOMAIN_DAYS} days is a common phishing trait).")
    else:
        a.passes.append(f"Sender domain is {age_days // 365} years old.")
    return when


# ---------------------------------------------------------------------------
# MCP tool
# ---------------------------------------------------------------------------

def _resolve_path(eml_path: str) -> Path:
    p = Path(eml_path.strip().strip("'\""))
    return (p if p.is_absolute() else FINAL_DIR / p).resolve()


@mcp.tool()
async def analyze_eml(eml_path: str) -> str:
    """
    Analyze a .eml email file for phishing indicators in its headers: SPF/DKIM/DMARC
    results from Authentication-Results, From vs Reply-To mismatch, and the sender
    domain's age via WHOIS (under 30 days is suspicious). Returns a LOW/MEDIUM/HIGH
    suspicion verdict with the specific reasons. Relative paths are resolved from the
    Sentry Analyst folder, e.g. "sample_data/phishing_email.eml".
    """
    path = _resolve_path(eml_path)
    if not path.is_file():
        return f"Email file not found: {eml_path}"
    if path.stat().st_size > MAX_EML_BYTES:
        return f"Email file is larger than {MAX_EML_BYTES // (1024 * 1024)} MB; refusing to parse."

    with path.open("rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    a = Assessment()
    verdicts = check_auth(msg, a)
    from_addr, reply_to = check_reply_to(msg, a)
    sender_domain = _domain_of(from_addr)
    if sender_domain:
        whois_domain = registrable_domain(sender_domain)
        age = await check_domain_age(whois_domain, a)
    else:
        whois_domain, age = "(none)", "domain age unknown (no parsable From address)"
        a.flag(2, "From header has no parsable email address.")

    level = "HIGH" if a.score >= HIGH_AT else "MEDIUM" if a.score >= MEDIUM_AT else "LOW"
    try:
        label = path.relative_to(FINAL_DIR).as_posix()
    except ValueError:
        label = path.as_posix()

    auth_line = ", ".join(f"{m.upper()}={verdicts.get(m, 'missing')}" for m in ("spf", "dkim", "dmarc"))
    out = [
        "EMAIL HEADER ANALYSIS",
        f"File: {label}",
        f"Subject: {msg.get('Subject', '(none)')}",
        f"Date: {msg.get('Date', '(none)')}",
        "",
        f"VERDICT: {level} suspicion (score {a.score}; HIGH >= {HIGH_AT}, MEDIUM >= {MEDIUM_AT})",
        "",
        f"Authentication: {auth_line if verdicts else 'no Authentication-Results header'}",
        f"From: {msg.get('From', '(none)')}",
        f"Reply-To: {reply_to}",
        f"Sender domain: {sender_domain or '(none)'} (WHOIS checked: {whois_domain}) - {age}",
        "",
        "Reasons for suspicion:" if a.reasons else "Reasons for suspicion: none found.",
        *(f"  - {r}" for r in a.reasons),
    ]
    if a.passes:
        out += ["Reassuring signs:", *(f"  - {p}" for p in a.passes)]
    out += ["", "Note: header analysis only; links and attachments in the body were not inspected."]
    return "\n".join(out)


if __name__ == "__main__":
    mcp.run()  # stdio transport
