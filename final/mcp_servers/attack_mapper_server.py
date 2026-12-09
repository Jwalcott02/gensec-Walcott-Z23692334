"""
Sentry Analyst - MITRE ATT&CK technique mapper MCP server (Stage 2).

Exposes one tool, map_to_attack(query), which searches the local ATT&CK vector
store (final/attack_db/, built by build_attack_db.py) and returns the
best-matching techniques as plain text. Matches on threat groups or software
(malware/tools) are expanded into the techniques they are known to use, so a
malware family name or threat-intel label leads straight to TTPs.

Search is hybrid:
  1. Exact matches first: ATT&CK IDs (T1055, G0007, S0367) and known names or
     aliases that appear in the query ("Fancy Bear" -> APT28). Pure similarity
     search gets these wrong because, e.g., all "... Bear" groups embed alike.
  2. Similarity search (Gemini query embedding + cosine) fills the rest.

The store is loaded once per server process, not rebuilt or reopened per call.
The Gemini embedding key (for embedding the query) comes from the environment.
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from attack_store import (  # noqa: E402  (load .env first)
    DB_DIR,
    EMBEDDING_KEY_VARS,
    MANIFEST,
    TECHNIQUE_INDEX,
    embedding_key_present,
    open_store,
    redact,
)
from mcp.server.mcpserver import MCPServer  # noqa: E402

for _noisy in ("httpx", "httpcore", "chromadb"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

TOP_K = 5  # results returned per query
MAX_EXACT = 3  # cap on exact name/alias/ID matches, so a long log line can't flood the results
MIN_NAME_LEN_IN_TEXT = 5  # shorter names (e.g. "Net", "at") only match when they are the whole query
MAX_LINKED_TECHNIQUES = 12  # techniques listed per matched group/software
DESC_CHARS = 450

_ATTACK_ID = re.compile(r"\b([TGS]\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

mcp = MCPServer("sentry-attack-mapper")

_store = None
_technique_index: dict[str, str] = {}
_by_attack_id: dict[str, str] = {}  # "T1055" -> doc id
_by_name: dict[str, str] = {}  # lowercased name or alias -> doc id
_name_patterns: list[tuple[re.Pattern[str], str]] = []  # whole-word patterns for names in free text
_group_labels: dict[str, str] = {}  # "APT-C-36" -> "APT-C-36 (G0099, aka Blind Eagle)"


def _load():
    """Open the persisted store and build the name/alias index once. Keep library output off stdout (the MCP channel)."""
    global _store, _technique_index
    if _store is not None:
        return _store

    with contextlib.redirect_stdout(sys.stderr):
        store = open_store("retrieval_query")
        everything = store.get(include=["metadatas"])
    _technique_index = json.loads(TECHNIQUE_INDEX.read_text(encoding="utf-8"))

    in_text: dict[str, str] = {}  # names that may also match inside a longer query
    for doc_id, m in zip(everything["ids"], everything["metadatas"]):
        _by_attack_id[m["attack_id"].upper()] = doc_id
        aliases = [a.strip() for a in m.get("aliases", "").split(",") if a.strip()]
        names = [m["name"]] + aliases
        if m.get("kind") == "group":
            # Spelled out wherever a group is mentioned, so the LLM never has to recall aliases itself.
            aka = f", aka {', '.join(aliases[:2])}" if aliases else ""
            _group_labels[m["name"]] = f"{m['name']} ({m['attack_id']}{aka})"
        if m.get("kind") == "technique" and ": " in m["name"]:
            names.append(m["name"].split(": ", 1)[1])  # sub-technique's own name, e.g. "PowerShell"
        for name in names:
            _by_name.setdefault(name.lower(), doc_id)
            # Inside free text, only match proper nouns (groups, software). Technique names are
            # often ordinary words ("Server", "Botnet") that would cause false hits in log lines;
            # similarity search already handles behavior descriptions well.
            if m.get("kind") != "technique" and len(name) >= MIN_NAME_LEN_IN_TEXT:
                in_text.setdefault(name.lower(), doc_id)

    # Longest names first so "Cobalt Strike" wins over a shorter overlapping name.
    for name in sorted(in_text, key=len, reverse=True):
        _name_patterns.append((re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])"), in_text[name]))

    _store = store
    return _store


def _exact_matches(query: str) -> list[str]:
    q = query.lower().strip()
    found: list[str] = []

    def add(doc_id: str | None) -> None:
        if doc_id and doc_id not in found:
            found.append(doc_id)

    for m in _ATTACK_ID.finditer(query):
        add(_by_attack_id.get(m.group(1).upper()))
    add(_by_name.get(q))
    for pattern, doc_id in _name_patterns:
        if len(found) >= MAX_EXACT:
            break
        if pattern.search(q):
            add(doc_id)
    return found[:MAX_EXACT]


def _short(text: str, limit: int = DESC_CHARS) -> str:
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def _technique_list(ids: str) -> str:
    items = [i.strip() for i in ids.split(",") if i.strip()]
    # Parent techniques first; they read better than a wall of sub-techniques.
    items.sort(key=lambda i: ("." in i, i))
    shown = [f"{i} {_technique_index.get(i, '')}".strip() for i in items[:MAX_LINKED_TECHNIQUES]]
    more = f" (+{len(items) - len(shown)} more)" if len(items) > len(shown) else ""
    return "; ".join(shown) + more


def _format(m: dict, how: str, n: int) -> str:
    kind = m.get("kind")
    if kind == "technique":
        lines = [
            f"{n}. {m['attack_id']} {m['name']}  [technique, {how}]",
            f"   Tactics: {m.get('tactics') or 'n/a'}",
            f"   {_short(m.get('description', ''))}",
        ]
    else:
        label = "threat group" if kind == "group" else m.get("software_type", "software")
        lines = [f"{n}. {m['name']} ({m['attack_id']})  [{label}, {how}]"]
        if m.get("aliases"):
            lines.append(f"   Also known as: {m['aliases']}")
        if kind == "software" and m.get("groups"):
            groups = [g.strip() for g in m["groups"].split(",") if g.strip()]
            lines.append(f"   Used by groups: {'; '.join(_group_labels.get(g, g) for g in groups)}")
        if kind == "group" and m.get("software"):
            lines.append(f"   Uses software: {_short(m['software'], 200)}")
        lines.append(f"   Techniques: {_technique_list(m.get('techniques', '')) or 'none recorded'}")
        lines.append(f"   {_short(m.get('description', ''))}")
    if m.get("url"):
        lines.append(f"   {m['url']}")
    return "\n".join(lines)


@mcp.tool()
def map_to_attack(query: str) -> str:
    """
    Map an IOC finding, malware family, threat-intel label, threat group, or log/behavior
    description to MITRE ATT&CK. Returns the top matching technique IDs, names and
    descriptions as plain text. Matches on threat groups or software (malware/tools)
    also list the techniques they are known to use.
    Examples: "DCRat", "Emotet", "Fancy Bear", "T1055",
    "powershell -enc downloading a payload", "many failed SSH logins followed by a success".
    """
    query = (query or "").strip()
    if not query:
        return "No query given. Describe a finding, behavior, malware family, or threat group."
    if not (DB_DIR.exists() and TECHNIQUE_INDEX.exists()):
        return "The ATT&CK database has not been built yet. From the final/ folder run: uv run build_attack_db.py"
    if not embedding_key_present():
        return f"ATT&CK mapping unavailable: set {' or '.join(EMBEDDING_KEY_VARS)} in final/.env."

    try:
        store = _load()
        exact_ids = _exact_matches(query)
        results: list[tuple[dict, str]] = []
        if exact_ids:
            got = store.get(ids=exact_ids, include=["metadatas"])
            meta_by_id = dict(zip(got["ids"], got["metadatas"]))
            results = [(meta_by_id[i], "exact name/ID match") for i in exact_ids if i in meta_by_id]

        if len(results) < TOP_K:
            hits = store.similarity_search_with_relevance_scores(query, k=TOP_K + len(results))
            seen = {m["attack_id"] for m, _ in results}
            for doc, score in hits:
                if len(results) >= TOP_K:
                    break
                if doc.metadata["attack_id"] not in seen:
                    seen.add(doc.metadata["attack_id"])
                    results.append((doc.metadata, f"similarity {score:.2f}"))
    except Exception as exc:  # never echo keys from provider errors
        return f"ATT&CK mapping failed: {type(exc).__name__}: {redact(str(exc))[:200]}"

    if not results:
        return "The ATT&CK database is empty. Rebuild it with: uv run build_attack_db.py --rebuild"

    header = f'MITRE ATT&CK matches for: "{query}"'
    notes = []
    if not exact_ids:
        notes.append(
            "No exact ATT&CK name, alias or ID was found in the query; these are the closest semantic "
            "matches, so verify they fit before citing them."
        )
    if not MANIFEST.exists():
        notes.append("The ATT&CK database build did not finish, so results may be incomplete.")
    body = "\n\n".join(_format(m, how, i) for i, (m, how) in enumerate(results, 1))
    return "\n".join([header, *(f"Note: {n}" for n in notes)]) + "\n\n" + body


if __name__ == "__main__":
    mcp.run()  # stdio transport
