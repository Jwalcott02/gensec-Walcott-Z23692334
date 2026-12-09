"""
Build the local MITRE ATT&CK vector store used by the attack_mapper MCP server.

  uv run build_attack_db.py            build, or resume an interrupted build
  uv run build_attack_db.py --rebuild  delete attack_db/ and start over

Steps:
  1. Pull Enterprise ATT&CK with attackcti: techniques, groups, software, and the
     "uses" relationships that link them. Tries MITRE's TAXII server first and
     falls back to MITRE's official STIX bundle on GitHub (still read via attackcti).
  2. Turn each object into one short document. Only compact text is embedded
     (ID, name, aliases, tactics, a description excerpt); the longer description
     and the linked technique IDs are stored as metadata.
  3. Embed with Gemini (models/gemini-embedding-001) in small batches, pacing to
     stay under the free tier's 30,000 tokens/minute, and persist to final/attack_db/.

Builds are resumable: documents already in the store are skipped, so if a
rate limit or network error stops the build, just run it again.

The Gemini key comes from GOOGLE_API_KEY (or GEMINI_API_KEY) in the environment
or final/.env. Nothing is hard-coded.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import httpx
from dotenv import load_dotenv

FINAL_DIR = Path(__file__).resolve().parent
load_dotenv(FINAL_DIR / ".env")

from mcp_servers.attack_store import (  # noqa: E402  (needs .env loaded first)
    DB_DIR,
    EMBEDDING_KEY_VARS,
    EMBEDDING_MODEL,
    MANIFEST,
    SOURCE_CACHE,
    TECHNIQUE_INDEX,
    embedding_key_present,
    open_store,
    redact,
)

STIX_BUNDLE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)

# Rate pacing for Gemini's free tier (30,000 tokens/minute). Stay well under it.
TOKENS_PER_MINUTE_BUDGET = 24_000
TOKENS_PER_BATCH = 3_000  # small batches => short, even pauses
CHARS_PER_TOKEN = 3.5  # conservative estimate (real ratio is ~4 for English)
MAX_RETRIES = 6

# How much text to embed vs. store.
EMBED_DESC_CHARS = {"technique": 450, "group": 350, "software": 300}
STORED_DESC_CHARS = 1200


# ---------------------------------------------------------------------------
# 1. Fetch ATT&CK via attackcti
# ---------------------------------------------------------------------------

def fetch_enterprise(source: str) -> dict:
    from attackcti import MitreAttackClient

    if source in ("auto", "taxii"):
        try:
            print("Fetching Enterprise ATT&CK from MITRE's TAXII server (can take a few minutes)...")
            return MitreAttackClient().get_enterprise(stix_format=True)
        except Exception as exc:  # TAXII is often slow or returns 502
            if source == "taxii":
                raise
            print(f"  TAXII unavailable ({type(exc).__name__}); falling back to MITRE's STIX bundle on GitHub.")

    if not SOURCE_CACHE.exists():
        print("Downloading MITRE's Enterprise ATT&CK STIX bundle (~55 MB)...")
        SOURCE_CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = SOURCE_CACHE.with_suffix(".part")
        with httpx.stream("GET", STIX_BUNDLE_URL, timeout=120, follow_redirects=True) as resp:
            resp.raise_for_status()
            with tmp.open("wb") as fh:
                for chunk in resp.iter_bytes():
                    fh.write(chunk)
        tmp.replace(SOURCE_CACHE)
    else:
        print(f"Using cached STIX bundle at {SOURCE_CACHE.relative_to(FINAL_DIR)}")

    return MitreAttackClient(local_paths={"enterprise": str(SOURCE_CACHE)}, connect_taxii=False).get_enterprise(
        stix_format=True
    )


# ---------------------------------------------------------------------------
# 2. Build documents
# ---------------------------------------------------------------------------

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_HTML = re.compile(r"</?[^>]+>")


def clean(text: str | None) -> str:
    text = _CITATION.sub("", text or "")
    text = _MD_LINK.sub(r"\1", text)
    text = _HTML.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(",;:") + "..."


def attack_ref(obj) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def active(obj) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build_documents(data: dict) -> tuple[list[dict], dict[str, str]]:
    """Return (documents, technique_index). Each document: id, text, metadata."""
    techniques = [t for t in data["techniques"] if active(t)]
    groups = [g for g in data["groups"] if active(g)]
    software = [s for s in list(data["malware"]) + list(data["tools"]) if active(s)]

    by_stix_id: dict[str, tuple[str, str]] = {}  # stix id -> (attack id, name)
    for obj in techniques + groups + software:
        aid, _ = attack_ref(obj)
        if aid:
            by_stix_id[obj["id"]] = (aid, obj["name"])

    technique_index = {by_stix_id[t["id"]][0]: t["name"] for t in techniques if t["id"] in by_stix_id}

    # "uses" relationships: group -> technique, group -> software, software -> technique
    uses_tech: dict[str, set[str]] = defaultdict(set)  # group/software stix id -> technique IDs
    group_software: dict[str, set[str]] = defaultdict(set)  # group stix id -> software names
    software_groups: dict[str, set[str]] = defaultdict(set)  # software stix id -> group names
    for rel in data["relationships"]:
        if rel.get("relationship_type") != "uses" or not active(rel):
            continue
        src, tgt = rel["source_ref"], rel["target_ref"]
        if src not in by_stix_id or tgt not in by_stix_id:
            continue
        if tgt.startswith("attack-pattern--"):
            uses_tech[src].add(by_stix_id[tgt][0])
        elif src.startswith("intrusion-set--") and tgt.startswith(("malware--", "tool--")):
            group_software[src].add(by_stix_id[tgt][1])
            software_groups[tgt].add(by_stix_id[src][1])

    docs: list[dict] = []

    for t in techniques:
        aid, url = attack_ref(t)
        if not aid:
            continue
        desc = clean(t.get("description"))
        tactics = sorted({p["phase_name"] for p in t.get("kill_chain_phases", [])})
        parent = technique_index.get(aid.split(".")[0]) if "." in aid else None
        title = f"{parent}: {t['name']}" if parent else t["name"]
        text = (
            f"ATT&CK technique {aid} {title}. Tactics: {', '.join(tactics) or 'n/a'}. "
            f"Platforms: {', '.join(t.get('x_mitre_platforms', [])) or 'n/a'}. "
            f"{clip(desc, EMBED_DESC_CHARS['technique'])}"
        )
        docs.append({
            "id": f"technique:{aid}",
            "text": text,
            "metadata": {
                "kind": "technique", "attack_id": aid, "name": title,
                "tactics": ", ".join(tactics), "url": url or "",
                "description": clip(desc, STORED_DESC_CHARS),
            },
        })

    for g in groups:
        aid, url = attack_ref(g)
        if not aid:
            continue
        desc = clean(g.get("description"))
        aliases = [a for a in g.get("aliases", []) if a != g["name"]]
        tools = sorted(group_software[g["id"]])
        text = (
            f"ATT&CK threat group {aid} {g['name']}. Also known as: {', '.join(aliases) or 'n/a'}. "
            f"Uses software: {', '.join(tools[:25]) or 'n/a'}. {clip(desc, EMBED_DESC_CHARS['group'])}"
        )
        docs.append({
            "id": f"group:{aid}",
            "text": text,
            "metadata": {
                "kind": "group", "attack_id": aid, "name": g["name"],
                "aliases": ", ".join(aliases), "software": ", ".join(tools),
                "techniques": ", ".join(sorted(uses_tech[g["id"]])), "url": url or "",
                "description": clip(desc, STORED_DESC_CHARS),
            },
        })

    for s in software:
        aid, url = attack_ref(s)
        if not aid:
            continue
        desc = clean(s.get("description"))
        aliases = [a for a in s.get("x_mitre_aliases", []) if a != s["name"]]
        users = sorted(software_groups[s["id"]])
        text = (
            f"ATT&CK {s['type']} {aid} {s['name']}. Also known as: {', '.join(aliases) or 'n/a'}. "
            f"Used by groups: {', '.join(users) or 'n/a'}. {clip(desc, EMBED_DESC_CHARS['software'])}"
        )
        docs.append({
            "id": f"software:{aid}",
            "text": text,
            "metadata": {
                "kind": "software", "software_type": s["type"], "attack_id": aid, "name": s["name"],
                "aliases": ", ".join(aliases), "groups": ", ".join(users),
                "techniques": ", ".join(sorted(uses_tech[s["id"]])), "url": url or "",
                "description": clip(desc, STORED_DESC_CHARS),
            },
        })

    return docs, technique_index


# ---------------------------------------------------------------------------
# 3. Embed in paced batches and persist
# ---------------------------------------------------------------------------

def est_tokens(text: str) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1


def batches(docs: list[dict]):
    batch, tokens = [], 0
    for doc in docs:
        t = est_tokens(doc["text"])
        if batch and tokens + t > TOKENS_PER_BATCH:
            yield batch, tokens
            batch, tokens = [], 0
        batch.append(doc)
        tokens += t
    if batch:
        yield batch, tokens


def is_rate_limit(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "429" in msg or "resource_exhausted" in msg or "rate limit" in msg or "quota" in msg


def embed_all(store, docs: list[dict]) -> None:
    total_tokens = sum(est_tokens(d["text"]) for d in docs)
    eta_min = total_tokens / TOKENS_PER_MINUTE_BUDGET
    print(f"Embedding {len(docs)} documents (~{total_tokens:,} tokens, ~{eta_min:.0f} min at the paced rate)...")

    done = 0
    for batch, tokens in batches(docs):
        started = time.monotonic()
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                store.add_texts(
                    texts=[d["text"] for d in batch],
                    metadatas=[d["metadata"] for d in batch],
                    ids=[d["id"] for d in batch],
                )
                break
            except Exception as exc:
                if not is_rate_limit(exc) or attempt == MAX_RETRIES:
                    print(f"\nStopped: {redact(str(exc))[:300]}")
                    print("Progress is saved. Run this script again to resume.")
                    sys.exit(1)
                wait = min(15 * 2 ** (attempt - 1), 120)
                print(f"\n  Rate limited; waiting {wait}s (attempt {attempt}/{MAX_RETRIES})...")
                time.sleep(wait)

        done += len(batch)
        print(f"\r  {done}/{len(docs)} embedded", end="", flush=True)

        # Pace so tokens/minute stays under budget: a batch of N tokens "costs" N/budget minutes.
        min_interval = tokens / TOKENS_PER_MINUTE_BUDGET * 60
        if (elapsed := time.monotonic() - started) < min_interval:
            time.sleep(min_interval - elapsed)
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the local MITRE ATT&CK vector store.")
    parser.add_argument("--rebuild", action="store_true", help="delete attack_db/ and build from scratch")
    parser.add_argument("--source", choices=["auto", "taxii", "github"], default="auto",
                        help="where attackcti loads ATT&CK from (default: TAXII, falling back to GitHub)")
    args = parser.parse_args()

    if not embedding_key_present():
        sys.exit(f"No Gemini key found. Set {' or '.join(EMBEDDING_KEY_VARS)} in your environment or final/.env.")

    if args.rebuild and DB_DIR.exists():
        print(f"Removing {DB_DIR.relative_to(FINAL_DIR)}/ ...")
        shutil.rmtree(DB_DIR)
    DB_DIR.mkdir(parents=True, exist_ok=True)

    data = fetch_enterprise(args.source)
    docs, technique_index = build_documents(data)
    kinds = defaultdict(int)
    for d in docs:
        kinds[d["metadata"]["kind"]] += 1
    print(f"Prepared {len(docs)} documents: " + ", ".join(f"{k}: {n}" for k, n in kinds.items()))

    TECHNIQUE_INDEX.write_text(json.dumps(technique_index, indent=0), encoding="utf-8")

    store = open_store("retrieval_document")
    existing = set(store.get(include=[])["ids"])
    todo = [d for d in docs if d["id"] not in existing]
    if existing:
        print(f"Resuming: {len(existing)} already embedded, {len(todo)} remaining.")
    if todo:
        embed_all(store, todo)

    MANIFEST.write_text(json.dumps({
        "built_at": datetime.now(timezone.utc).isoformat(),
        "embedding_model": EMBEDDING_MODEL,
        "documents": len(docs),
        "counts": kinds,
    }, indent=2), encoding="utf-8")
    print(f"Done. ATT&CK store ready at {DB_DIR.relative_to(FINAL_DIR)}/ ({len(docs)} documents).")


if __name__ == "__main__":
    main()
