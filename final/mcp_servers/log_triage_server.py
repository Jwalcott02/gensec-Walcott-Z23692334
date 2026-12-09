"""
Sentry Analyst - log triage MCP server (Stage 3).

Exposes one tool, analyze_log(log_path), which:
  1. Parses an SSH/auth-log style file (one entry per line, each with a
     timestamp, source IP, and success/failure status).
  2. Applies simple heuristic rules (regex + a sliding time window, no ML/LLM):
     flag any source IP with 5+ failed logins within 5 minutes, and note when
     that IP later logs in successfully (possible account compromise).
  3. Chains into the other Sentry Analyst tools for every flagged IP, acting as
     an MCP client: lookup_ip on the threat_intel server and map_to_attack on
     the attack_mapper server.
  4. Returns one consolidated plain-text report.

The downstream servers are launched exactly as defined in fastagent.config.yaml
(one source of truth). This server needs no API keys of its own; the servers it
calls load theirs from final/.env / the environment as usual.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import shutil
import sys
from collections import defaultdict
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

FINAL_DIR = Path(__file__).resolve().parents[1]
load_dotenv(FINAL_DIR / ".env")

from mcp import ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402

# Detection rule
FAIL_THRESHOLD = 5
WINDOW = timedelta(minutes=5)

# Enrichment limits
MAX_ENRICHED_IPS = 4  # VirusTotal's free tier allows ~4 lookups/minute
TOOL_TIMEOUT_SECONDS = 90
ATTACK_RESULTS_SHOWN = 4
MAX_LOG_BYTES = 50 * 1024 * 1024

# Where the other servers' launch commands are defined (override for testing).
CONFIG_PATH = Path(os.getenv("SENTRY_FASTAGENT_CONFIG") or FINAL_DIR / "fastagent.config.yaml")

mcp = MCPServer("sentry-log-triage")


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

_IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})"
_SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")  # Dec  8 10:21:03
_ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")  # 2026-12-08T10:21:03

# sshd's own wording first, then generic fallbacks for other auth-log styles.
_SSHD_FAIL = re.compile(rf"Failed \S+ for (?:invalid user )?(?P<user>\S+) from {_IP}")
_SSHD_OK = re.compile(rf"Accepted \S+ for (?P<user>\S+) from {_IP}")
_ANY_IP = re.compile(rf"(?:\bfrom\s+|rhost=|src=|ip=){_IP}", re.IGNORECASE)
_ANY_USER = re.compile(r"(?:\bfor\s+(?:invalid user\s+)?|user=)(?P<user>[\w.@-]+)", re.IGNORECASE)
_ANY_FAIL = re.compile(r"\b(?:fail(?:ed|ure)?|invalid|denied|refused)\b", re.IGNORECASE)
_ANY_OK = re.compile(r"\b(?:accepted|success(?:ful)?|logged in)\b", re.IGNORECASE)


@dataclass
class AuthEvent:
    line_no: int
    ts: datetime
    ip: str
    user: str
    ok: bool


def _parse_ts(line: str, now: datetime) -> datetime | None:
    if m := _ISO_TS.match(line):
        return datetime.fromisoformat(m.group("ts").replace(" ", "T"))
    if m := _SYSLOG_TS.match(line):
        # Classic syslog has no year: assume this year, or last year if that would be in the future.
        ts = datetime.strptime(f"{now.year} {' '.join(m.group('ts').split())}", "%Y %b %d %H:%M:%S")
        return ts.replace(year=now.year - 1) if ts > now + timedelta(days=1) else ts
    return None


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_line(line: str, line_no: int, now: datetime) -> AuthEvent | None:
    ts = _parse_ts(line, now)
    if ts is None:
        return None
    if m := _SSHD_FAIL.search(line):
        ok, user, ip = False, m.group("user"), m.group("ip")
    elif m := _SSHD_OK.search(line):
        ok, user, ip = True, m.group("user"), m.group("ip")
    else:
        ip_m = _ANY_IP.search(line)
        if not ip_m:
            return None
        if _ANY_FAIL.search(line):
            ok = False
        elif _ANY_OK.search(line):
            ok = True
        else:
            return None
        user_m = _ANY_USER.search(line)
        ip, user = ip_m.group("ip"), (user_m.group("user") if user_m else "?")
    ip = _valid_ip(ip)
    return AuthEvent(line_no, ts, ip, user, ok) if ip else None


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    ip: str
    burst: list[AuthEvent]  # the densest window of failures that met the rule
    total_failures: int
    success_after: AuthEvent | None  # first successful login from this IP after the burst began

    @property
    def users(self) -> list[str]:
        return list(dict.fromkeys(e.user for e in self.burst))

    def attack_queries(self) -> list[tuple[str, str]]:
        """(stage label, map_to_attack query) for each observed stage of the attack."""
        burst = "Repeated failed SSH password login attempts from a single IP (brute force, password guessing)"
        if len(self.users) >= 3:
            burst += " against many different usernames"
        queries = [("failed-login burst", burst)]
        if self.success_after:
            queries.append((
                "successful login afterwards",
                "Attacker logged in successfully using a compromised valid account after guessing its password",
            ))
        return queries


def detect(events: list[AuthEvent]) -> list[Finding]:
    """Flag IPs with FAIL_THRESHOLD+ failures inside any WINDOW-long span (sliding window)."""
    failures: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if not e.ok:
            failures[e.ip].append(e)

    findings = []
    for ip, fails in failures.items():
        fails.sort(key=lambda e: e.ts)
        best: tuple[int, int] | None = None
        start = 0
        for end in range(len(fails)):
            while fails[end].ts - fails[start].ts > WINDOW:
                start += 1
            if end - start + 1 >= FAIL_THRESHOLD and (best is None or end - start > best[1] - best[0]):
                best = (start, end)
        if best:
            burst = fails[best[0]: best[1] + 1]
            success = next(
                (e for e in sorted(events, key=lambda e: e.ts) if e.ok and e.ip == ip and e.ts >= burst[0].ts),
                None,
            )
            findings.append(Finding(ip, burst, len(fails), success))
    # Most severe first: a success after the burst, then the biggest burst.
    findings.sort(key=lambda f: (f.success_after is None, -len(f.burst)))
    return findings


# ---------------------------------------------------------------------------
# Chaining: call the other MCP servers' tools
# ---------------------------------------------------------------------------

def _expand_env(value: str) -> str:
    """Resolve ${VAR} / ${VAR:default} the same way fast-agent does in its config."""
    return re.sub(r"\$\{([^}:]+)(?::([^}]*))?\}", lambda m: os.getenv(m.group(1), m.group(2) or ""), value)


def _server_params(name: str) -> StdioServerParameters:
    config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    spec = config["mcp"]["servers"][name]
    env = dict(os.environ)  # includes keys loaded from .env
    for key, value in (spec.get("env") or {}).items():
        env[key] = _expand_env(str(value))
    return StdioServerParameters(
        command=shutil.which(spec["command"]) or spec["command"],
        args=[_expand_env(str(a)) for a in spec.get("args", [])],
        env=env,
        cwd=str(spec.get("cwd") or FINAL_DIR),
    )


async def _connect(stack: AsyncExitStack, name: str) -> tuple[ClientSession | None, str | None]:
    try:
        read, write = await stack.enter_async_context(stdio_client(_server_params(name), errlog=sys.stderr))
        session = await stack.enter_async_context(ClientSession(read, write))
        await asyncio.wait_for(session.initialize(), timeout=60)
        return session, None
    except Exception as exc:
        return None, f"could not start the {name} server ({type(exc).__name__})"


async def _call(session: ClientSession | None, startup_error: str | None, tool: str, args: dict) -> Any:
    """Return the tool's result (dict for JSON results, else text), or an error string prefixed with '!'."""
    if session is None:
        return f"!{startup_error}"
    try:
        res = await asyncio.wait_for(session.call_tool(tool, args), timeout=TOOL_TIMEOUT_SECONDS)
    except Exception as exc:
        return f"!{tool} failed ({type(exc).__name__})"
    text = "\n".join(getattr(c, "text", "") for c in res.content).strip()
    if res.is_error:
        return f"!{tool} returned an error: {text[:300]}"
    if isinstance(res.structured_content, dict) and "verdict" in res.structured_content:
        return res.structured_content
    try:
        return json.loads(text)
    except ValueError:
        return text


async def enrich(findings: list[Finding]) -> tuple[dict[str, Any], dict[str, Any]]:
    """lookup_ip for each flagged IP, map_to_attack for each distinct pattern."""
    intel: dict[str, Any] = {}
    attack: dict[str, Any] = {}
    async with AsyncExitStack() as stack:
        # Opened one after the other: stdio sessions must be closed by the task that opened them.
        ti, ti_err = await _connect(stack, "threat_intel")
        am, am_err = await _connect(stack, "attack_mapper")
        for f in findings[:MAX_ENRICHED_IPS]:
            intel[f.ip] = await _call(ti, ti_err, "lookup_ip", {"ip_address": f.ip})
            for _, q in f.attack_queries():
                if q not in attack:
                    attack[q] = await _call(am, am_err, "map_to_attack", {"query": q})
    return intel, attack


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _fmt_ts(ts: datetime) -> str:
    return ts.strftime("%b %d %H:%M:%S")


def _fmt_span(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    return f"{secs // 60}m {secs % 60}s" if secs >= 60 else f"{secs}s"


def _intel_lines(result: Any) -> list[str]:
    if isinstance(result, str):
        return [f"    {result.lstrip('!')}"]
    if "error" in result:
        return [f"    {result['error']}"]
    lines = [
        f"    Verdict: {result.get('verdict', '?').upper()} | severity {result.get('severity', '?')}"
        f" | confidence {result.get('confidence', '?')}"
    ]
    for src in result.get("sources", []):
        lines.append(f"    - {src['provider']} [{src['severity']}]: {src['summary']}")
    for note in result.get("notes", []):
        lines.append(f"    Note: {note}")
    return lines


def _attack_lines(finding: Finding, attack: dict[str, Any]) -> list[str]:
    """Top ATT&CK matches per attack stage, without repeating a technique across stages."""
    lines: list[str] = []
    shown: set[str] = set()
    stages = finding.attack_queries()
    for n, (label, query) in enumerate(stages):
        result = str(attack.get(query, "!not looked up"))
        if result.startswith("!"):
            lines.append(f"    {result[1:]}")
            continue
        entries = [re.sub(r"^\d+\.\s*", "", l.strip()) for l in result.splitlines() if re.match(r"^\d+\. ", l)]
        if not entries:  # e.g. "database not built"
            lines.append(f"    {result.strip()[:300]}")
            continue
        limit = ATTACK_RESULTS_SHOWN if n == 0 else 2
        fresh = [e for e in entries if e.split()[0] not in shown][:limit]
        shown.update(e.split()[0] for e in fresh)
        if len(stages) > 1:
            lines.append(f"    {label}:")
        lines += [f"    - {e}" for e in fresh]
    return lines


def build_report(path_label: str, total_lines: int, events: list[AuthEvent], findings: list[Finding],
                 intel: dict[str, Any], attack: dict[str, Any]) -> str:
    ok = sum(e.ok for e in events)
    out = [
        "LOG TRIAGE REPORT",
        f"File: {path_label}",
        f"Parsed {len(events)} auth events from {total_lines} lines "
        f"({ok} successful, {len(events) - ok} failed; {total_lines - len(events)} lines not recognized).",
        f"Rule: {FAIL_THRESHOLD}+ failed logins from the same source IP within "
        f"{int(WINDOW.total_seconds() // 60)} minutes.",
        "",
    ]

    compromised = [f for f in findings if f.success_after]
    if not findings:
        out.append("RESULT: no IPs matched the brute-force rule.")
    else:
        summary = f"RESULT: {len(findings)} IP(s) flagged"
        if compromised:
            summary += (f"; {len(compromised)} logged in successfully after the attack "
                        "(possible account compromise, investigate first)")
        out.append(summary + ".")

    for n, f in enumerate(findings, 1):
        first, last = f.burst[0], f.burst[-1]
        out += [
            "",
            f"[{n}] {f.ip}",
            f"  Why flagged: {len(f.burst)} failed logins in {_fmt_span(last.ts - first.ts)} "
            f"({_fmt_ts(first.ts)} to {_fmt_ts(last.ts)}, lines {first.line_no}-{last.line_no}); "
            f"{f.total_failures} failures from this IP in total.",
            f"  Usernames tried: {', '.join(f.users)}",
        ]
        if f.success_after:
            s = f.success_after
            out.append(f"  !! Followed by a SUCCESSFUL login as '{s.user}' at {_fmt_ts(s.ts)} "
                       f"(line {s.line_no}): possible account compromise.")
        if f.ip in intel:
            out.append("  Threat intel (lookup_ip):")
            out += _intel_lines(intel[f.ip])
            out.append("  MITRE ATT&CK (map_to_attack):")
            out += _attack_lines(f, attack)
        else:
            out.append(f"  Not enriched: only the first {MAX_ENRICHED_IPS} flagged IPs are looked up per run "
                       "(VirusTotal free-tier limit).")

    flagged = {f.ip for f in findings}
    others: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for e in events:
        if e.ip not in flagged:
            others[e.ip][0 if e.ok else 1] += 1
    if others:
        out += ["", "Not flagged (below threshold):"]
        out += [f"  {ip}: {s} successful, {fl} failed" for ip, (s, fl) in sorted(others.items())]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# MCP tool
# ---------------------------------------------------------------------------

def _resolve_path(log_path: str) -> Path:
    p = Path(log_path.strip().strip("'\""))
    if not p.is_absolute():
        p = FINAL_DIR / p  # e.g. "sample_data/auth_sample.log"
    return p.resolve()


@mcp.tool()
async def analyze_log(log_path: str) -> str:
    """
    Triage an SSH/auth-log style file. Flags any source IP with 5+ failed logins within
    5 minutes (brute force), notes if that IP later logged in successfully, and for each
    flagged IP automatically runs lookup_ip (threat intel) and map_to_attack (MITRE ATT&CK).
    Returns one consolidated plain-text report. Relative paths are resolved from the
    Sentry Analyst folder, e.g. "sample_data/auth_sample.log".
    """
    path = _resolve_path(log_path)
    if not path.is_file():
        return f"Log file not found: {log_path}"
    if path.stat().st_size > MAX_LOG_BYTES:
        return f"Log file is larger than {MAX_LOG_BYTES // (1024 * 1024)} MB; split it and analyze the parts."

    now = datetime.now()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    events = [e for i, line in enumerate(lines, 1) if line.strip() and (e := parse_line(line, i, now))]
    total = sum(1 for line in lines if line.strip())
    if not events:
        return (f"No auth events recognized in {log_path}. Expected one entry per line with a timestamp, a source "
                "IP, and a success/failure status (e.g. sshd 'Failed password ... from <ip>' lines).")

    findings = detect(events)
    intel, attack = await enrich(findings) if findings else ({}, {})
    try:
        label = path.relative_to(FINAL_DIR).as_posix()
    except ValueError:
        label = path.as_posix()
    return build_report(label, total, events, findings, intel, attack)


if __name__ == "__main__":
    mcp.run()  # stdio transport
