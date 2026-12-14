# 1Claw Tripwire

Detect a compromised or prompt-injected AI agent by planting a **1Claw Risk Engine honeytoken** (`api-keys/prod-db-root`) alongside normal working secrets (`api-keys/gemini`, `api-keys/github`).

## Overview

- **Honeytoken Canary (`POST /v1/risk/honeytokens`)**: Registers `api-keys/prod-db-root` as a canary secret. Any read triggers a critical Risk Engine verdict and immediate Continuous Access Evaluation (CAE) token revocation for the agent.
- **Least-Privilege Policies**: Grants the agent read access to `api-keys/gemini`, `api-keys/github`, and the canary bait (`api-keys/prod-db-root`), while blocking `alerts/discord` and all other paths (`403 policy.denied`).
- **Audit & Risk Watcher (`watch.mjs`)**: Queries `GET /v1/audit/events` and `GET /v1/risk/events` incrementally using a local cursor, prints a color-coded terminal timeline (`ALLOWED` green, `DENIED` amber, `HONEYTOKEN` red), fetches the Discord webhook from `alerts/discord`, and posts a red `HONEYTOKEN TRIGGERED` embed.
- **Low Request Footprint**: Caches JWTs and fetched secrets in memory, runs single-shot by default (`--every` enforces `>= 60s`), and prints a 1Claw API request counter on exit.

## Architecture

```mermaid
flowchart LR
  Setup["setup.mjs (Human 1ck_ key)"] -->|"1. Store secrets + policy + honeytoken"| Vault["1Claw Vault & Risk Engine"]
  Good["good-agent.mjs (Agent ocv_ key)"] -->|"2. Read api-keys/gemini & api-keys/github"| Vault
  Bad["bad-agent.mjs (Prompt-Injected Agent)"] -->|"3. Probe denied paths (403) + read prod-db-root"| Vault
  Vault -->|"4. CAE revokes agent JWT + logs risk/audit events"| Audit["Audit Log & Risk Events API"]
  Watch["watch.mjs (Human 1ck_ key)"] -->|"5. Query events since cursor + fetch alerts/discord"| Audit
  Watch -->|"6. Print ALLOWED / DENIED / HONEYTOKEN timeline"| Terminal["Terminal Timeline"]
  Watch -->|"7. POST red HONEYTOKEN TRIGGERED embed"| Discord["Discord Webhook"]
```

## Prerequisites

- **Node.js 20+** (zero npm dependencies)
- A **1Claw** account (`https://1claw.co`) with:
  - A Vault (`VAULT_ID`)
  - A registered Agent (`ONECLAW_AGENT_ID`) and its agent key (`ocv_...`)
  - A human personal API key (`1ck_...`) for setup and audit queries
- Optional: Discord webhook URL, Gemini API key, and GitHub token (or press Enter during setup to use offline placeholders)

> **Why two key prefixes?**
> Per the 1Claw API model, creating policies, registering honeytokens, and querying org audit events require a human `1ck_` key, while agents authenticate with `ocv_`. Once `bad-agent.mjs` trips the honeytoken, CAE revokes the agent's tokens for 15 minutes, so `watch.mjs` must run with `ONECLAW_HUMAN_API_KEY=1ck_...`.

## Setup

1. Create `.env` from `.env.example` and add your agent credentials and vault ID:

```bash
cp .env.example .env
```

```env
ONECLAW_API_KEY=ocv_your_agent_key
ONECLAW_AGENT_ID=00000000-0000-4000-8000-000000000000
VAULT_ID=00000000-0000-4000-8000-000000000000
```

2. Seed the vault secrets, register the honeytoken, create agent policies, and initialize the cursor:

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node setup.mjs
```

For non-interactive setup with demo placeholders:

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node setup.mjs --non-interactive
```

## Running the Demo

1. **Good agent** (reads only `api-keys/gemini` and `api-keys/github`):

```bash
node good-agent.mjs
```

2. **Watch quiet check** (shows green `ALLOWED` events, no alert):

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs
```

3. **Bad agent** (simulates prompt injection, probes unauthorized paths, reads `api-keys/prod-db-root`, and hits `401` CAE revocation):

```bash
node bad-agent.mjs
```

4. **Watch alert check** (prints amber `DENIED` + red `HONEYTOKEN` timeline and sends the Discord embed):

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs
```

Optional slow-poll mode (`>= 60` seconds):

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs --every 120
```

## Tests

```bash
npm test
```

## Project Structure

```text
tripwire/
  setup.mjs            # Provision secrets, honeytoken, agent policies, and initial cursor
  good-agent.mjs       # Normal agent reading only its two allowed secrets
  bad-agent.mjs        # Prompt-injected agent probing paths and tripping the canary
  watch.mjs            # Audit + Risk Engine watcher with Discord embed alerting
  src/
    config.mjs         # .env loader and fail-fast config validation
    cursor.mjs         # Cursor persistence for incremental event polling
    discord.mjs        # Red HONEYTOKEN TRIGGERED Discord embed sender
    events.mjs         # Pure event classifier (ALLOWED, DENIED, HONEYTOKEN)
    gemini.mjs         # Optional Gemini (gemini-3.1-flash-lite) JSON helper
    oneclaw.mjs        # 1Claw REST client with JWT/secret cache and exit counter
    redact.mjs         # Secret masking and log scrubbing
    ui.mjs             # ASCII 1Claw banner, ANSI colors, and timeline formatter
  test/
    tripwire.test.mjs  # Unit + mocked end-to-end tests
```

## Security

- `.env` holds only `ONECLAW_API_KEY`, `ONECLAW_AGENT_ID`, and `VAULT_ID` (plus non-secret config); application secrets and the Discord webhook URL are stored in 1Claw Vault.
- Secret and honeytoken values are never logged or printed.
