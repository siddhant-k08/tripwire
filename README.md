# 1Claw Tripwire

Detect a prompt-injected or compromised AI agent by planting a **1Claw Risk Engine honeytoken** (`api-keys/prod-db-root`) alongside normal working secrets (`api-keys/gemini`, `api-keys/github`).

## What It Demonstrates

- **Honeytoken Canary Secrets**: Uses 1Claw's documented Risk Engine (`POST /v1/risk/honeytokens`) to mark `api-keys/prod-db-root` as a canary secret inside your vault.
- **Least-Privilege Policies**: Grants the agent read access to its working secrets (`api-keys/gemini`, `api-keys/github`) and the decoy bait (`api-keys/prod-db-root`), while blocking `alerts/discord` and unrelated paths (`403 policy.denied`).
- **Silent Detection + Continuous Access Evaluation (CAE)**: A normal agent (`good-agent.mjs`) never touches the bait. A prompt-injected agent (`bad-agent.mjs`) enumerates paths, trips `api-keys/prod-db-root`, and triggers 1Claw's critical risk verdict and immediate token revocation.
- **Tamper-Evident Audit & Risk Watch (`watch.mjs`)**: Queries `GET /v1/audit/events` and `GET /v1/risk/events` since the last local cursor, prints a color-coded terminal timeline (`ALLOWED` green, `DENIED` amber, `HONEYTOKEN` red), fetches the Discord webhook URL from `alerts/discord` in the vault, and posts a red `HONEYTOKEN TRIGGERED` embed.
- **Free-Tier Budget Friendly**: Caches JWTs and fetched secrets in memory, runs single-shot by default (enforces `>= 60s` when polling with `--every`), and prints a 1Claw API request counter at exit.

## Architecture

```mermaid
flowchart LR
  Setup["setup.mjs (Human 1ck_ key)"] -->|"1. Store 4 secrets + policy + honeytoken"| Vault["1Claw Vault & Risk Engine"]
  Good["good-agent.mjs (Agent ocv_ key)"] -->|"2. Read api-keys/gemini & api-keys/github"| Vault
  Bad["bad-agent.mjs (Prompt-Injected Agent)"] -->|"3. Probe denied paths (403) + read prod-db-root"| Vault
  Vault -->|"4. CAE revokes agent JWT + logs risk/audit events"| Audit["Audit Log & Risk Events API"]
  Watch["watch.mjs (Human 1ck_ key)"] -->|"5. Query events since cursor + fetch alerts/discord"| Audit
  Watch -->|"6. Print ALLOWED / DENIED / HONEYTOKEN timeline"| Terminal["Colored Terminal Output"]
  Watch -->|"7. POST red HONEYTOKEN TRIGGERED embed"| Discord["Discord Webhook"]
```

## Prerequisites

- **Node.js 20+** (zero external npm dependencies; uses native `fetch` and ESM `.mjs`)
- A **1Claw** account (`https://1claw.co`) with:
  - One Vault (`VAULT_ID`)
  - One registered Agent (`ONECLAW_AGENT_ID`) and its agent API key (`ocv_...`)
  - A personal human API key (`1ck_...`) for setup and audit watching (never stored in `.env`)
- Optional: A Discord channel webhook URL, a Gemini API key, and a GitHub token (or press Enter during `setup.mjs` to use offline demo placeholders).

> **Why `1ck_...` for `setup.mjs` / `watch.mjs` and `ocv_...` for agents?**
> Per the 1Claw API docs, managing policies, registering honeytokens, and querying the org audit trail require a human `1ck_` credential, while agents authenticate with `ocv_` via `POST /v1/auth/agent-token`. In addition, triggering a honeytoken causes 1Claw CAE to revoke the agent's active tokens for 15 minutes, so `watch.mjs` must use the human `1ck_` key on the command line rather than the compromised agent's key.

## Setup Steps

1. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

2. Edit `.env` and fill in ONLY your 1Claw credentials (`ONECLAW_API_KEY`, `ONECLAW_AGENT_ID`, `VAULT_ID`). Put your agent key (`ocv_...`) in `ONECLAW_API_KEY`:

```env
ONECLAW_API_KEY=ocv_your_agent_key
ONECLAW_AGENT_ID=00000000-0000-4000-8000-000000000000
VAULT_ID=00000000-0000-4000-8000-000000000000
```

3. Run `setup.mjs` using your human personal API key (`1ck_...`) passed transiently on the command line (never written to `.env`):

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node setup.mjs
```

`setup.mjs` will prompt you (with hidden terminal input) for `api-keys/gemini`, `api-keys/github`, and `alerts/discord`, generate a random decoy secret at `api-keys/prod-db-root` (never printed), register the 1Claw honeytoken, create least-privilege agent policies, and initialize `.tripwire-cursor.json`.

For automated/offline runs with demo placeholders:

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node setup.mjs --non-interactive
```

## Demo Script

Run these four commands in order:

### 1. Run the good agent (normal workload)

```bash
node good-agent.mjs
```

Reads only `api-keys/gemini` and `api-keys/github`, caches secrets in memory, and completes its harmless task.

### 2. Run `watch.mjs` (quiet check)

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs
```

Expected output: green `ALLOWED` timeline entries for `api-keys/gemini` and `api-keys/github`, followed by `[QUIET] No honeytoken hits or denied reads. All clear.` No Discord alert fires.

### 3. Run the bad agent (simulated prompt injection)

```bash
node bad-agent.mjs
```

Receives an untrusted prompt-injection payload, enumerates accessible secrets, probes unauthorized paths (`credentials/aws-root`, `alerts/discord` -> `403`), reads `api-keys/prod-db-root` (value never printed), and hits immediate CAE token revocation (`401`) on its follow-up check.

### 4. Run `watch.mjs` (alert fires)

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs
```

Expected output: amber `DENIED` entries for the probed paths, a red `HONEYTOKEN` entry for `api-keys/prod-db-root`, and a red `HONEYTOKEN TRIGGERED` Discord embed posted via the webhook URL fetched from `alerts/discord`.

Optional slow-poll mode (minimum 60 seconds enforced):

```bash
ONECLAW_HUMAN_API_KEY=1ck_your_human_key node watch.mjs --every 120
```

## How to Record the Demo

1. **Prepare two windows side by side**:
   - Left: Terminal (font size 16pt+, dark background, `100x34` window) inside the `tripwire` directory.
   - Right: Discord channel targeted by `alerts/discord` (empty or cleared of old test messages), plus optionally the 1Claw Dashboard Risk Engine page (`https://1claw.co`).
2. **Pre-run `setup.mjs` before recording** (or record it at the start if showing provisioning) so `.tripwire-cursor.json` is freshly initialized and your `1ck_` key is NOT shown on screen (export `ONECLAW_HUMAN_API_KEY` in a shell variable before starting the recording: `read -s ONECLAW_HUMAN_API_KEY && export ONECLAW_HUMAN_API_KEY`).
3. **Record the 4-act sequence (45 to 60 seconds total)**:
   - Act 1 (`0:00-0:12`): Run `node good-agent.mjs` -> highlight green `READ` lines and low request count.
   - Act 2 (`0:12-0:22`): Run `node watch.mjs` -> point out green `ALLOWED` timeline and `[QUIET]` status; Discord remains silent.
   - Act 3 (`0:22-0:38`): Run `node bad-agent.mjs` -> pause briefly on the injected input, `DENIED (403)` probes, `TRIPPED` honeytoken, and `[CAE REVOKED - HTTP 401]`.
   - Act 4 (`0:38-0:55`): Run `node watch.mjs` -> show amber `DENIED` + red `HONEYTOKEN` timeline and pan focus to the red `HONEYTOKEN TRIGGERED` embed appearing in Discord.
4. **Post-demo cleanup**:
   - Wait 15 minutes for the CAE verdict TTL to expire (or review/rotate keys in the 1Claw Dashboard) before re-running `good-agent.mjs` with the same agent ID.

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
    gemini.mjs         # Gemini (gemini-3.1-flash-lite) JSON helper (500/503 retry only)
    oneclaw.mjs        # 1Claw REST client with JWT/secret cache and exit counter
    redact.mjs         # Secret masking and log scrubbing
    ui.mjs             # ASCII 1Claw banner, ANSI colors, and timeline formatter
  test/
    tripwire.test.mjs  # Unit + mocked end-to-end tests (`npm test`)
```

## Security Notes

- Only `ONECLAW_API_KEY`, `ONECLAW_AGENT_ID`, and `VAULT_ID` (plus non-secret config) are placed in `.env`.
- Secret values and honeytoken values are never hardcoded, logged, or printed.
- On-chain sends are disabled by default (`ENABLE_TX=false`, testnet `sepolia` only).
- `gemini-3.1-flash-lite` helper retries only on HTTP `500` and `503`, never on `429`.
