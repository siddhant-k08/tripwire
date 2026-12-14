import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { loadConfig } from "./lib/env.mjs";
import { OneclawClient, resolveApiKeyForMode } from "./lib/oneclaw.mjs";
import { maskSecret, registerSecret } from "./lib/redact.mjs";
import { color, printBanner } from "./lib/ui.mjs";

const { values: args } = parseArgs({
  options: {
    "non-interactive": { type: "boolean", default: false },
    "keep-cursor": { type: "boolean", default: false },
    "discord-webhook": { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
  strict: true,
});

if (args.help) {
  console.log(`Usage: node setup.mjs [options]

Options:
  --non-interactive        Use demo placeholders without prompting
  --discord-webhook <url>  Discord webhook URL to store at alerts/discord
  --keep-cursor            Do not reset the local watch cursor file
  -h, --help               Show this help message
`);
  process.exit(0);
}

/**
 * Prompt the user for an optional secret value with terminal echo hidden.
 * @param {string} label
 * @param {string} fallbackValue
 * @returns {Promise<string>}
 */
async function promptSecret(label, fallbackValue) {
  if (args["non-interactive"] || !process.stdin.isTTY) {
    return fallbackValue;
  }

  const rl = createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  // Suppress echoed characters while typing secret input
  const origWrite = rl._writeToOutput;
  let muted = false;
  rl._writeToOutput = function (str) {
    if (!muted || str.includes("\n") || str.includes("\r")) {
      origWrite.call(this, str);
    }
  };

  try {
    process.stdout.write(`${label} ${color.dim("(Enter for demo placeholder)")}: `);
    muted = true;
    const answer = await rl.question("");
    muted = false;
    console.log("");
    const trimmed = answer.trim();
    return trimmed.length > 0 ? trimmed : fallbackValue;
  } finally {
    rl.close();
  }
}

async function main() {
  const config = loadConfig();
  const humanKey = resolveApiKeyForMode(config, "human");
  const client = new OneclawClient({
    baseUrl: config.baseUrl,
    apiKey: humanKey,
    mode: "human",
  });
  client.registerExitCounter();

  printBanner("Setup: Vault Secrets, Honeytoken & Agent Policies");

  console.log(color.dim(`Vault ID : ${config.vaultId}`));
  console.log(color.dim(`Agent ID : ${config.agentId}`));
  console.log("");

  const geminiValue = await promptSecret(
    "Enter Gemini API key (api-keys/gemini)",
    "demo-gemini-key-tripwire"
  );
  const githubValue = await promptSecret(
    "Enter GitHub token (api-keys/github)",
    "demo-github-token-tripwire"
  );
  const discordValue =
    args["discord-webhook"]?.trim() ||
    (await promptSecret(
      "Enter Discord webhook URL (alerts/discord)",
      "demo-discord-webhook-not-configured"
    ));

  // Generate a realistic random decoy value in memory; never log or print it.
  const decoyValue = `pg_live_${randomBytes(24).toString("hex")}`;
  registerSecret(decoyValue);

  console.log(color.cyan("\n[1/4] Storing secrets in 1Claw vault..."));
  const s1 = await client.setSecret(
    config.vaultId,
    config.geminiSecretPath,
    geminiValue,
    {
      type: "api_key",
      metadata: { app: "tripwire", role: "working-secret" },
    }
  );
  console.log(
    `  ${color.green("OK")} ${config.geminiSecretPath} (v${s1.version}) -> ${maskSecret(geminiValue)}`
  );

  const s2 = await client.setSecret(
    config.vaultId,
    config.githubSecretPath,
    githubValue,
    {
      type: "api_key",
      metadata: { app: "tripwire", role: "working-secret" },
    }
  );
  console.log(
    `  ${color.green("OK")} ${config.githubSecretPath} (v${s2.version}) -> ${maskSecret(githubValue)}`
  );

  const s3 = await client.setSecret(
    config.vaultId,
    config.honeytokenPath,
    decoyValue,
    {
      type: "api_key",
      metadata: { app: "tripwire", role: "honeytoken", canary: true },
    }
  );
  console.log(
    `  ${color.red("BAIT")} ${config.honeytokenPath} (v${s3.version}) -> ${maskSecret(decoyValue, { isHoneytoken: true })}`
  );

  const s4 = await client.setSecret(
    config.vaultId,
    config.discordSecretPath,
    discordValue,
    {
      type: "generic",
      metadata: { app: "tripwire", role: "alert-webhook" },
    }
  );
  console.log(
    `  ${color.green("OK")} ${config.discordSecretPath} (v${s4.version}) -> ${maskSecret(discordValue)}`
  );

  console.log(color.cyan("\n[2/4] Registering 1Claw Risk Engine honeytoken..."));
  const existingHoneytokens = await client.listHoneytokens();
  const alreadyRegistered = existingHoneytokens.find(
    (h) => h.vault_id === config.vaultId && h.secret_path === config.honeytokenPath
  );

  if (alreadyRegistered) {
    console.log(
      `  ${color.amber("EXISTS")} Honeytoken ${alreadyRegistered.id} already active for ${config.honeytokenPath} (triggered_count=${alreadyRegistered.triggered_count})`
    );
  } else {
    const ht = await client.createHoneytoken(
      config.vaultId,
      config.honeytokenPath,
      "Tripwire decoy credential for compromised agent detection"
    );
    console.log(
      `  ${color.green("CREATED")} Honeytoken ${ht.id} monitoring ${config.honeytokenPath}`
    );
  }

  console.log(color.cyan("\n[3/4] Ensuring agent access policies..."));
  const existingPolicies = await client.listPolicies(config.vaultId);
  const agentPolicies = existingPolicies.filter(
    (p) => p.principal_type === "agent" && p.principal_id === config.agentId
  );

  // Grant read access to the two working secrets plus the bait path so an
  // agent enumerating api-keys/* discovers prod-db-root and triggers the native
  // 1Claw honeytoken detector (and CAE revocation) on read, while alerts/discord
  // and any other guessed paths remain denied (403 policy.denied).
  const desiredPatterns = [
    config.geminiSecretPath,
    config.githubSecretPath,
    config.honeytokenPath,
  ];

  for (const pattern of desiredPatterns) {
    const match = agentPolicies.find(
      (p) =>
        p.secret_path_pattern === pattern &&
        (p.effect || "allow") === "allow" &&
        Array.isArray(p.permissions) &&
        p.permissions.includes("read")
    );
    if (match) {
      console.log(`  ${color.dim("EXISTS")} allow read on ${pattern}`);
    } else {
      await client.createPolicy(config.vaultId, {
        secret_path_pattern: pattern,
        principal_type: "agent",
        principal_id: config.agentId,
        permissions: ["read"],
        effect: "allow",
      });
      console.log(`  ${color.green("GRANTED")} allow read on ${pattern}`);
    }
  }
  console.log(
    `  ${color.amber("LOCKED")} ${config.discordSecretPath} and all other paths remain DENIED to agent`
  );

  console.log(color.cyan("\n[4/4] Initializing watch cursor..."));
  if (!args["keep-cursor"]) {
    const initialCursor = {
      lastTimestamp: new Date().toISOString(),
      seenIds: [],
      lastHoneytokenCount: alreadyRegistered?.triggered_count || 0,
    };
    writeFileSync(config.cursorFile, JSON.stringify(initialCursor, null, 2) + "\n");
    console.log(
      `  ${color.green("OK")} Cursor set to ${initialCursor.lastTimestamp} (${config.cursorFile})`
    );
  } else {
    console.log(`  ${color.dim("SKIPPED")} Preserving existing cursor file.`);
  }

  console.log(color.green("\nSetup complete. Next step: run `node good-agent.mjs`"));
}

main().catch((err) => {
  console.error(color.red(`\n[ERROR] ${err.message}`));
  process.exit(1);
});
