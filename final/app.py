"""
Sentry Analyst - Stage 0 entry point.

Goal of the full app: a unified security assistant. The user talks to it in
natural language and it routes each request to the right specialized tool,
with the tools exposed through the Model Context Protocol (MCP).

Built on fast-agent-mcp. How it grows in later stages:
  1. Write an MCP server (e.g. servers/<name>.py) and register it under
     mcp.servers in fastagent.config.yaml.
  2. Add a Specialist to SPECIALISTS below, listing that server in `servers`
     and any API keys it needs in `required_env`.
  3. Once there are 2+ specialists, a fast-agent router is created automatically
     and becomes the natural-language front door; no other changes needed.

Stage 0 scope: one specialist, no MCP servers, no router. Just a chat loop.

Run:  uv run app.py   (or: python app.py after pip install -r requirements.txt)
"""

import asyncio
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv
from fast_agent.core.fastagent import FastAgent

BASE_DIR = Path(__file__).resolve().parent

# Load secrets from final/.env into the process environment. Nothing is hard-coded;
# fast-agent reads ANTHROPIC_API_KEY from the environment on its own.
load_dotenv(BASE_DIR / ".env")

# Keep relative paths (config now, MCP server commands later) working no matter
# where the app is launched from.
os.chdir(BASE_DIR)

MODEL = os.getenv("SENTRY_MODEL", "sonnet")  # fast-agent model alias or full model id
BASE_REQUIRED_ENV = ["ANTHROPIC_API_KEY"]
ROUTER_NAME = "sentry_router"


@dataclass(frozen=True)
class Specialist:
    """One specialized agent. `servers` are MCP server names from fastagent.config.yaml."""

    name: str
    instruction: str
    servers: list[str] = field(default_factory=list)
    required_env: list[str] = field(default_factory=list)  # keys its tools need, read from env only


# ---------------------------------------------------------------------------
# Specialist registry: add new capabilities here in later stages.
# ---------------------------------------------------------------------------
SPECIALISTS: list[Specialist] = [
    Specialist(
        name="sentry_analyst",
        instruction="""
            You are Sentry Analyst, a security assistant.
            Answer security questions clearly and accurately.
            You do not have any tools yet. If a request needs one (for example scanning
            a URL, a file, or logs), say that the capability is not available yet
            instead of guessing.
        """,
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
    required = BASE_REQUIRED_ENV + [var for spec in SPECIALISTS for var in spec.required_env]
    missing = sorted({name for name in required if not os.getenv(name)})
    if missing:
        sys.exit(
            f"Missing required environment variable(s): {', '.join(missing)}\n"
            f"Copy .env.example to .env in {BASE_DIR} and fill in the values."
        )


ENTRY_AGENT = register_agents()


async def main() -> None:
    check_environment()
    async with fast.run() as agent:
        await agent.interactive(agent_name=ENTRY_AGENT)


if __name__ == "__main__":
    asyncio.run(main())
