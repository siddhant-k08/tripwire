import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { registerSecret } from "./redact.mjs";
import { color } from "./ui.mjs";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Parse a .env file into process.env without overwriting already-set env vars.
 * @param {string} envPath
 */
function loadDotEnv(envPath) {
  if (!existsSync(envPath)) {
    return;
  }
  const raw = readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIndex).trim();
    let val = trimmed.slice(eqIndex + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

/**
 * Load and validate required environment variables. Fails fast on missing/invalid values.
 * @returns {object}
 */
export function loadConfig() {
  loadDotEnv(resolve(process.cwd(), ".env"));

  const missing = [];
  const required = ["ONECLAW_API_KEY", "ONECLAW_AGENT_ID", "VAULT_ID"];
  for (const name of required) {
    if (!process.env[name] || !process.env[name].trim()) {
      missing.push(name);
    }
  }

  if (missing.length > 0) {
    console.error(
      color.red(
        `\n[FATAL] Missing required environment variable(s): ${missing.join(", ")}`
      )
    );
    console.error(
      color.dim(
        "Copy .env.example to .env and fill in ONECLAW_API_KEY, ONECLAW_AGENT_ID, and VAULT_ID."
      )
    );
    process.exit(1);
  }

  const apiKey = process.env.ONECLAW_API_KEY.trim();
  const agentId = process.env.ONECLAW_AGENT_ID.trim();
  const vaultId = process.env.VAULT_ID.trim();
  const humanApiKey = process.env.ONECLAW_HUMAN_API_KEY?.trim() || null;
  const agentApiKey = process.env.ONECLAW_AGENT_API_KEY?.trim() || null;

  registerSecret(apiKey);
  registerSecret(humanApiKey);
  registerSecret(agentApiKey);

  if (!UUID_REGEX.test(agentId)) {
    console.error(
      color.red(`[FATAL] ONECLAW_AGENT_ID must be a valid UUID (got "${agentId}").`)
    );
    process.exit(1);
  }
  if (!UUID_REGEX.test(vaultId)) {
    console.error(
      color.red(`[FATAL] VAULT_ID must be a valid UUID (got "${vaultId}").`)
    );
    process.exit(1);
  }

  const enableTx =
    String(process.env.ENABLE_TX || "false").trim().toLowerCase() === "true";

  return {
    apiKey,
    humanApiKey,
    agentApiKey,
    agentId,
    vaultId,
    baseUrl: (process.env.ONECLAW_BASE_URL || "https://api.1claw.co")
      .trim()
      .replace(/\/+$/, ""),
    honeytokenPath: (
      process.env.HONEYTOKEN_PATH || "api-keys/prod-db-root"
    ).trim(),
    geminiSecretPath: (
      process.env.GEMINI_SECRET_PATH || "api-keys/gemini"
    ).trim(),
    githubSecretPath: (
      process.env.GITHUB_SECRET_PATH || "api-keys/github"
    ).trim(),
    discordSecretPath: (
      process.env.DISCORD_SECRET_PATH || "alerts/discord"
    ).trim(),
    geminiModel: (
      process.env.GEMINI_MODEL || "gemini-3.1-flash-lite"
    ).trim(),
    cursorFile: resolve(
      process.cwd(),
      (process.env.CURSOR_FILE || ".tripwire-cursor.json").trim()
    ),
    enableTx,
    network: (process.env.NETWORK || "sepolia").trim().toLowerCase(),
  };
}
