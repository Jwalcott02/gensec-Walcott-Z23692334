"""
Sentry Analyst - Stage 0 entry point.

Goal of the full app: a unified security assistant. The user talks to it in
natural language and it routes each request to the right specialized tool,
with the tools exposed through the Model Context Protocol (MCP).

Built on fast-agent-mcp. How it grows in later stages:
  1. Write an MCP server (e.g. mcp_servers/<name>.py) and register it under
     mcp.servers in fastagent.config.yaml.
  2. Add a Specialist to SPECIALISTS below, listing that server in `servers`
     and any API keys it needs in `required_env`.
  3. Once there are 2+ specialists, a fast-agent router is created automatically
     and becomes the natural-language front door; no other changes needed.

Stage 0: one specialist and a chat loop.
Stage 1: threat_intel specialist + threat_intel MCP server (VirusTotal,
         AbuseIPDB, Shodan); with two specialists the router is now active.
Stage 2: attack_mapper MCP server (MITRE ATT&CK vector store, built once with
         build_attack_db.py) added to the threat_intel specialist, tying
         threat intel and log findings to attacker techniques.
Stage 3: log_triage MCP server: heuristic brute-force detection on auth logs that
         chains into lookup_ip and map_to_attack for every flagged IP.
Stage 4: defense MCP server: HaveIBeenPwned password exposure checks and real API-key
         rotation against a local mock vault (mock_services/vault_api.py), which this
         app starts in the background if it is not already running.
Stage 5: email_analyzer MCP server: .eml header phishing analysis (SPF/DKIM/DMARC,
         From vs Reply-To, sender domain age via WHOIS) with a LOW/MEDIUM/HIGH verdict.

Run:  uv run app.py   (or: python app.py after pip install -r requirements.txt)
"""

import asyncio
import atexit
import os
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv
from fast_agent.core.fastagent import FastAgent

BASE_DIR = Path(__file__).resolve().parent

# Load secrets from final/.env into the process environment. Nothing is hard-coded;
# fast-agent reads the LLM provider key (ANTHROPIC_API_KEY / GROQ_API_KEY) on its own.
load_dotenv(BASE_DIR / ".env")

# Keep relative paths (config, MCP server commands) working no matter where the
# app is launched from.
os.chdir(BASE_DIR)

# LLM provider: the first one with a key set is used, unless SENTRY_MODEL overrides it.
LLM_PROVIDERS = {  # env var -> default fast-agent model string
    "ANTHROPIC_API_KEY": "sonnet",
    "GROQ_API_KEY": "groq.openai/gpt-oss-120b",
}


def pick_model() -> str | None:
    if override := os.getenv("SENTRY_MODEL"):
        return override
    return next((model for var, model in LLM_PROVIDERS.items() if os.getenv(var)), None)


MODEL = pick_model()
ROUTER_NAME = "sentry_router"

# Local helper services the MCP servers depend on: (name, script, health URL, env var it needs).
VAULT_URL = os.getenv("VAULT_URL", "http://127.0.0.1:8001").rstrip("/")
BACKGROUND_SERVICES = [
    ("mock vault", "mock_services/vault_api.py", f"{VAULT_URL}/health", "VAULT_ADMIN_TOKEN"),
]


@dataclass(frozen=True)
class Specialist:
    """One specialized agent. `servers` are MCP server names from fastagent.config.yaml."""

    name: str
    instruction: str
    servers: list[str] = field(default_factory=list)
    required_env: list[str] = field(default_factory=list)  # app refuses to start without these
    optional_env: list[str] = field(default_factory=list)  # warn if missing; the tool degrades gracefully
    setup_files: list[tuple[str, str]] = field(default_factory=list)  # (path, how to create it); warn if missing


# ---------------------------------------------------------------------------
# Specialist registry: add new capabilities here in later stages.
# ---------------------------------------------------------------------------
SPECIALISTS: list[Specialist] = [
    Specialist(
        name="sentry_analyst",
        instruction="""
            You are Sentry Analyst's general security analyst.
            Answer general security questions, explain concepts, and give guidance.
            You have no lookup tools. Indicator lookups (IPs, domains, URLs, file hashes,
            emails), MITRE ATT&CK mapping, log file analysis, email (.eml) phishing analysis,
            password breach checks and API key rotation belong to the threat_intel specialist.
            If a request needs a capability nobody has yet, say so plainly instead of guessing.
        """,
    ),
    Specialist(
        name="threat_intel",
        instruction="""
            You are Sentry Analyst's threat intelligence and response specialist. Use this agent
            whenever the user asks about an indicator of compromise (IP address, domain, URL,
            file hash (MD5/SHA1/SHA256), or email address, including defanged forms like
            hxxp://evil[.]com), wants something mapped to MITRE ATT&CK techniques/TTPs, wants a
            log file or a .eml email file analyzed, wants to know if a password has been
            breached, or wants a service's API key rotated.

            TOOL NAMES: call tools by their exact names, which are prefixed with their server:
              threat_intel__lookup_ioc, threat_intel__lookup_ip, threat_intel__lookup_domain,
              threat_intel__lookup_hash, attack_mapper__map_to_attack, log_triage__analyze_log,
              email_analyzer__analyze_eml, defense__check_credential_exposure,
              defense__rotate_api_key, defense__check_and_respond.
            Never call a tool by its bare name (for example "rotate_api_key"); that fails.

            Indicators:
            1. Extract every indicator from the request and call threat_intel__lookup_ioc for
               each one; it auto-detects the type and checks VirusTotal, AbuseIPDB and Shodan.
            2. For each indicator, lead with the consolidated verdict, severity and confidence,
               then one short line per source explaining why. Do not paste raw tool output.
            3. If a source errored, was not configured, or had no record, say so. Never fill
               gaps with guesses, and treat "not found" as "no data", not as "clean".
            4. Tie intel to attacker TTPs with attack_mapper__map_to_attack: when lookup results
               name a malware family or threat label (for example VirusTotal flagged_by or
               threat_label values, or Shodan threat tags), map that name. When the user gives a
               log line or describes behavior, map a short description of the behavior. Then
               connect the dots in one sentence, for example: "This IP is linked to DCRat, which
               maps to T1055 (Process Injection) and is used by APT-C-36." Only cite technique
               IDs, groups, aliases and software exactly as the tool returned them. Never add
               aliases, attributions or other facts from memory. Skip this step for indicators
               with no threat names and no behavior.
            5. End with a recommended next step that matches the verdict
               (for example block, investigate further, monitor, or no action needed).
            VirusTotal's free tier allows about 4 lookups per minute; if the user sends more
            than 4 indicators, check the first 4 and offer to continue.

            Log files: for a log file path (for example sample_data/auth_sample.log), call
            log_triage__analyze_log. It already does the threat-intel and ATT&CK lookups for
            every flagged IP, so do not repeat them. Summarize: flagged IPs and the exact
            pattern matched, any successful login after an attack (call that out first), the
            threat-intel verdict, the ATT&CK techniques, and recommended actions.

            Email files: for a .eml path (for example sample_data/phishing_email.eml), call
            email_analyzer__analyze_eml. Lead with the LOW/MEDIUM/HIGH suspicion verdict, then
            the specific reasons (SPF/DKIM/DMARC results, From vs Reply-To, sender domain age),
            then advice (for HIGH: do not click links or reply; report and delete). If domain
            age is unknown, say so rather than guessing.

            Credentials: defense__check_credential_exposure checks a password against known
            breaches; defense__rotate_api_key rotates a service's key in the vault;
            defense__check_and_respond checks a password and rotates the service's key
            automatically if it was breached. Never write the user's password anywhere in your
            reply, not in headings, tables or advice; call it "the password you provided".
            Report the breach count, and for rotations the HTTP status evidence (old key 200
            before, 401 after; new key 200). Keys only ever appear masked; do not try to reveal
            them. Remind the user once to change any breached password they still use.
        """,
        servers=["threat_intel", "attack_mapper", "log_triage", "defense", "email_analyzer"],
        optional_env=[
            "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY", "GOOGLE_API_KEY", "VAULT_ADMIN_TOKEN",
        ],
        setup_files=[("attack_db/manifest.json", "uv run build_attack_db.py")],
    ),
]


fast = FastAgent("Sentry Analyst", config_path=str(BASE_DIR / "fastagent.config.yaml"))


def register_agents() -> str:
    """Register every specialist (plus a router when there are several) and return the entry agent's name."""
    use_router = len(SPECIALISTS) > 1

    for spec in SPECIALISTS:
        async def _agent() -> None:  # fast-agent only needs a function to decorate
            pass

        fast.agent(
            name=spec.name,
            instruction=spec.instruction,
            servers=spec.servers,
            model=MODEL,
            default=not use_router,
        )(_agent)

    if not use_router:
        return SPECIALISTS[0].name

    async def _router() -> None:
        pass

    fast.router(
        name=ROUTER_NAME,
        agents=[spec.name for spec in SPECIALISTS],
        model=MODEL,
        default=True,
    )(_router)
    return ROUTER_NAME


def check_environment() -> None:
    """Exit early with a clear message if any required secret is missing."""
    if MODEL is None:
        sys.exit(
            f"No LLM provider key found. Set one of {', '.join(LLM_PROVIDERS)} in {BASE_DIR / '.env'}."
        )
    required = [var for spec in SPECIALISTS for var in spec.required_env]
    missing = sorted({name for name in required if not os.getenv(name)})
    if missing:
        sys.exit(
            f"Missing required environment variable(s): {', '.join(missing)}\n"
            f"Copy .env.example to .env in {BASE_DIR} and fill in the values."
        )
    for spec in SPECIALISTS:
        unset = [name for name in spec.optional_env if not os.getenv(name)]
        if unset:
            print(f"[warning] {spec.name}: {', '.join(unset)} not set; those sources will be skipped.")
        for path, how in spec.setup_files:
            if not (BASE_DIR / path).exists():
                print(f"[warning] {spec.name}: {path} not found; run `{how}` to enable it.")


def _is_up(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1) as resp:
            return resp.status == 200
    except OSError:
        return False


def start_background_services() -> None:
    """Start local helper services (the mock vault) if they are not already running; stop them on exit."""
    for name, script, health_url, needs_env in BACKGROUND_SERVICES:
        if _is_up(health_url):
            continue
        if needs_env and not os.getenv(needs_env):
            print(f"[warning] {name} not started: {needs_env} is not set in .env.")
            continue
        log = (BASE_DIR / script).with_suffix(".log").open("w", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(BASE_DIR / script)], cwd=BASE_DIR,
                                stdout=log, stderr=subprocess.STDOUT)
        atexit.register(proc.terminate)
        for _ in range(40):  # up to ~10s
            if _is_up(health_url):
                print(f"[info] started {name} at {health_url.rsplit('/', 1)[0]}")
                break
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        else:
            print(f"[warning] {name} did not become ready; see {Path(script).with_suffix('.log')}")
            continue
        if proc.poll() is not None:
            print(f"[warning] {name} exited on startup; see {Path(script).with_suffix('.log')}")


ENTRY_AGENT = register_agents()


async def main() -> None:
    check_environment()
    start_background_services()
    async with fast.run() as agent:
        await agent.interactive(agent_name=ENTRY_AGENT)


if __name__ == "__main__":
    asyncio.run(main())
