import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { createCursor, saveCursor } from "./src/cursor.mjs";
import { initSession } from "./src/oneclaw.mjs";
import { maskSecret, registerSecret } from "./src/redact.mjs";
import { color, printBanner, runMain } from "./src/ui.mjs";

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

async function promptSecret(label, fallbackValue) {
  if (args["non-interactive"] || !process.stdin.isTTY) {
    return fallbackValue;
  }

  const rl = createInterface({ input: process.stdin, output: process.stdout });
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
    return answer.trim() || fallbackValue;
  } finally {
    rl.close();
  }
}

runMain(async () => {
  const { config, client } = initSession("human");

  printBanner("Setup: Vault Secrets, Honeytoken & Agent Policies");
  console.log(color.dim(`Vault ID : ${config.vaultId}`));
  console.log(color.dim(`Agent ID : ${config.agentId}\n`));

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

  const decoyValue = `pg_live_${randomBytes(24).toString("hex")}`;
  registerSecret(decoyValue);

  const secretsToStore = [
    {
      path: config.geminiSecretPath,
      value: geminiValue,
      type: "api_key",
      metadata: { app: "tripwire", role: "working-secret" },
      isHoneytoken: false,
    },
    {
      path: config.githubSecretPath,
      value: githubValue,
      type: "api_key",
      metadata: { app: "tripwire", role: "working-secret" },
      isHoneytoken: false,
    },
    {
      path: config.honeytokenPath,
      value: decoyValue,
      type: "api_key",
      metadata: { app: "tripwire", role: "honeytoken", canary: true },
      isHoneytoken: true,
    },
    {
      path: config.discordSecretPath,
      value: discordValue,
      type: "generic",
      metadata: { app: "tripwire", role: "alert-webhook" },
      isHoneytoken: false,
    },
  ];

  console.log(color.cyan("\n[1/4] Storing secrets in 1Claw vault..."));
  for (const item of secretsToStore) {
    const res = await client.setSecret(config.vaultId, item.path, item.value, {
      type: item.type,
      metadata: item.metadata,
    });
    const badge = item.isHoneytoken ? color.red("BAIT") : color.green("OK");
    const masked = maskSecret(item.value, { isHoneytoken: item.isHoneytoken });
    console.log(`  ${badge} ${item.path} (v${res.version}) -> ${masked}`);
  }

  console.log(color.cyan("\n[2/4] Registering 1Claw Risk Engine honeytoken..."));
  const existingHoneytokens = await client.listHoneytokens();
  const existingHt = existingHoneytokens.find(
    (h) => h.vault_id === config.vaultId && h.secret_path === config.honeytokenPath
  );

  if (existingHt) {
    console.log(
      `  ${color.amber("EXISTS")} Honeytoken ${existingHt.id} already active for ${config.honeytokenPath} (triggered_count=${existingHt.triggered_count})`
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

  // Allow read on working secrets plus the bait path so enumerating api-keys/*
  // surfaces prod-db-root and triggers 1Claw's native honeytoken detector + CAE
  // on read, while alerts/discord and other paths stay denied (403 policy.denied).
  const allowedPaths = [
    config.geminiSecretPath,
    config.githubSecretPath,
    config.honeytokenPath,
  ];

  for (const pattern of allowedPaths) {
    const exists = agentPolicies.some(
      (p) =>
        p.secret_path_pattern === pattern &&
        (p.effect || "allow") === "allow" &&
        Array.isArray(p.permissions) &&
        p.permissions.includes("read")
    );
    if (exists) {
      console.log(`  ${color.dim("EXISTS")} allow read on ${pattern}`);
      continue;
    }
    await client.createPolicy(config.vaultId, {
      secret_path_pattern: pattern,
      principal_type: "agent",
      principal_id: config.agentId,
      permissions: ["read"],
      effect: "allow",
    });
    console.log(`  ${color.green("GRANTED")} allow read on ${pattern}`);
  }
  console.log(
    `  ${color.amber("LOCKED")} ${config.discordSecretPath} and all other paths remain DENIED to agent`
  );

  console.log(color.cyan("\n[4/4] Initializing watch cursor..."));
  if (args["keep-cursor"]) {
    console.log(`  ${color.dim("SKIPPED")} Preserving existing cursor file.`);
  } else {
    const cursor = createCursor();
    saveCursor(config.cursorFile, cursor);
    console.log(
      `  ${color.green("OK")} Cursor set to ${cursor.lastTimestamp} (${config.cursorFile})`
    );
  }

  console.log(color.green("\nSetup complete. Next step: run `node good-agent.mjs`"));
});
