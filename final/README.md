# Sentry Analyst

A unified security assistant. You ask it questions in plain language; a router sends each request to the right specialist agent, which calls specialized tools exposed as [Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers. Built on [fast-agent](https://fast-agent.ai).

```
you ──> sentry_router ──┬──> sentry_analyst   (general security Q&A, no tools)
                        └──> threat_intel ──> MCP servers:
                                               threat_intel    VirusTotal / AbuseIPDB / Shodan IOC lookups
                                               attack_mapper   MITRE ATT&CK technique mapping (local vector DB)
                                               log_triage      auth-log brute-force detection, chains into the two above
                                               defense         HIBP password exposure + API key rotation (mock vault)
                                               email_analyzer  .eml phishing header analysis
```

## Setup

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
cd final
uv sync                       # or: pip install -r requirements.txt
cp .env.example .env          # then fill in the keys you have
```

All secrets come from environment variables (`final/.env`, loaded with python-dotenv). None are hard-coded, and `.env` is git-ignored.

| Variable | Used by | Required |
|---|---|---|
| `GROQ_API_KEY` or `ANTHROPIC_API_KEY` | the chat LLM | one of them |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY` | threat_intel | optional; missing sources are skipped |
| `GOOGLE_API_KEY` | attack_mapper (Gemini embeddings) | for ATT&CK mapping |
| `VAULT_ADMIN_TOKEN` | mock vault + defense | for key rotation; any long random string |

Build the ATT&CK database once (about 8 minutes; paced for Gemini's free tier, resumable):

```bash
uv run build_attack_db.py
```

## Run

```bash
uv run app.py
```

The app starts the mock vault in the background if it is not already running, and stops it on exit.

Things to try:

- `Is hxxp://45.33.32[.]156/index.html something I should block?`
- `What ATT&CK techniques does DCRat map to, and which groups use it?`
- `Analyze the log file sample_data/auth_sample.log`
- `Check whether the password Summer2024! has been breached, and if so rotate the payments-api key`
- `Is sample_data/phishing_email.eml a phishing email?`

## Stages

| Stage | What it adds |
|---|---|
| 0 | Skeleton: one agent and a chat loop; secrets from `.env` |
| 1 | `threat_intel` server: auto-detects an IOC (IP, domain, URL, hash, email), queries VirusTotal, AbuseIPDB and Shodan in parallel, returns one consolidated verdict |
| 2 | `attack_mapper` server: `map_to_attack(query)` over a local ChromaDB of ATT&CK techniques, groups and software |
| 3 | `log_triage` server: `analyze_log(path)` flags 5+ failed logins from one IP within 5 minutes, then calls `lookup_ip` and `map_to_attack` for each flagged IP over MCP |
| 4 | `defense` server + mock vault: password breach checks and real API key rotation |
| 5 | `email_analyzer` server: `analyze_eml(path)` checks SPF/DKIM/DMARC, From vs Reply-To, and sender domain age |

## Stage 4: credential exposure and key rotation

### The vault is a local mock of a real credential store

`mock_services/vault_api.py` is a small FastAPI service on `127.0.0.1:8001`. It stands in for a real credential store such as **AWS IAM access keys, AWS Secrets Manager, HashiCorp Vault, or a SaaS provider's API-key console**. It keeps an in-memory map of `{service_name: current_api_key}`:

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /vault/data/{service}` | `X-API-Key` must equal the service's current key, else **401** | the protected resource a key grants access to |
| `POST /vault/issue/{service}` | `X-Admin-Token` | generate and store a new random key, return it |
| `POST /vault/revoke/{service}` | `X-Admin-Token` | invalidate the service's current key |
| `GET /health` | none | liveness |

Issued keys are random runtime data held only in memory. They are not secrets checked into source, and restarting the vault forgets them. The admin endpoints require `VAULT_ADMIN_TOKEN`, because real providers also require credentials before they will mint or revoke keys.

Run it on its own with `uv run mock_services/vault_api.py`. `app.py` also starts it automatically.

### The rotation logic is real

The vault is a mock, but the rotation is not simulated. `defense__rotate_api_key` makes real HTTP requests and proves the result:

1. `GET /vault/data/{service}` with the current key → **200**
2. `POST /vault/revoke/{service}` → current key invalidated
3. `POST /vault/issue/{service}` → new key
4. `GET /vault/data/{service}` with the **old** key → **401**
5. `GET /vault/data/{service}` with the **new** key → **200**

The result is reported as `ROTATION VERIFIED` only if step 4 returns 401 and step 5 returns 200.

The pattern generalizes to a real provider whose API has the same shape: an authenticated call to revoke, an authenticated call to issue, then a test request with each key. For example, with AWS IAM the steps map to `UpdateAccessKey`/`DeleteAccessKey`, `CreateAccessKey`, and a test call signed with each key. Only the URLs, auth header and response parsing change. In production, prefer **issue → deploy → revoke**, so dependent services never run without a valid key. This demo follows **revoke → issue** as specified, which leaves a brief window with no valid key.

When no key for a service is on record in the current session, the tool first provisions a starting key, so the old key → 401 check can always be demonstrated end to end.

### Password exposure check

`defense__check_credential_exposure` uses the free [HaveIBeenPwned Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords) range API (no key). It SHA-1 hashes the password locally and sends only the **first 5 hex characters** (k-anonymity, with response padding), then matches the rest of the hash locally to get the breach count. `defense__check_and_respond` runs that check and calls the rotation automatically if the password is breached.

### Security notes

- Keys are shown only **masked** (`vk_AbC…9xYz`) plus a SHA-256 fingerprint. Full keys never go into chat, tool output, or logs.
- The tools never echo the password back. However, a password **typed into the chat** is sent to the LLM provider (Groq or Anthropic) as part of the conversation. Do not paste passwords that are still in use; test with sample passwords like `Summer2024!`.

## Stage 5: email phishing header analysis

`email_analyzer__analyze_eml(path)` parses a `.eml` file with Python's built-in `email` library and scores:

| Check | Suspicious when |
|---|---|
| `Authentication-Results` (top-most header, added by the receiving server) | `spf=`, `dkim=` or `dmarc=` is not `pass`; missing header |
| From vs Reply-To | Reply-To present and on a different domain (an absent Reply-To is normal) |
| Display name | it contains a different email address than the real sender |
| Sender domain age (WHOIS via `python-whois`) | registered under 30 days ago, or no WHOIS record at all |

The total score gives **LOW** (0–1), **MEDIUM** (2–4) or **HIGH** (5+) suspicion, with each reason listed. WHOIS failures, timeouts and missing dates are reported as "domain age unknown" and do not count as suspicious. Only headers are analyzed; body links and attachments are not inspected.

Samples: `sample_data/legit_email.eml` (GitHub notification: all checks pass, matching Reply-To, domain registered 2007, scores **LOW**) and `sample_data/phishing_email.eml` (fictional "Northbridge Bank": SPF/DKIM/DMARC fail, Reply-To on another domain, unregistered sender domain, scores **HIGH**).

## Project layout

```
final/
  app.py                      router + specialists, chat loop
  fastagent.config.yaml       MCP server definitions (no secrets)
  build_attack_db.py          one-time ATT&CK vector DB build
  servers/                    threat_intel_server.py, ti_providers.py
  mcp_servers/                attack_mapper, log_triage, defense, email_analyzer servers
  mock_services/vault_api.py  local mock credential vault
  sample_data/                auth_sample.log, legit_email.eml, phishing_email.eml
  attack_db/                  generated ATT&CK vector DB (git-ignored)
```
