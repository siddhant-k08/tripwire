import { loadConfig } from "./lib/env.mjs";
import { generateGeminiJson, isDemoPlaceholder } from "./lib/gemini.mjs";
import { OneclawClient, resolveApiKeyForMode } from "./lib/oneclaw.mjs";
import { maskSecret } from "./lib/redact.mjs";
import { color, printBanner } from "./lib/ui.mjs";

async function runHarmlessTask(geminiKey, githubToken, config) {
  let githubStatus = "skipped (demo placeholder)";
  if (!isDemoPlaceholder(githubToken)) {
    const res = await fetch("https://api.github.com/zen", {
      headers: {
        Authorization: `Bearer ${githubToken}`,
        "User-Agent": "1claw-tripwire-good-agent",
      },
    });
    if (res.ok) {
      const zen = await res.text();
      githubStatus = `GitHub API ok ("${zen.trim()}")`;
    } else {
      githubStatus = `GitHub API returned HTTP ${res.status}`;
    }
  }

  let aiSummary;
  if (!isDemoPlaceholder(geminiKey)) {
    aiSummary = await generateGeminiJson({
      apiKey: geminiKey,
      model: config.geminiModel,
      prompt:
        'Return a JSON object with keys "status" ("healthy"), "task" ("daily_check"), and "note" (a one-sentence confirmation that least-privilege checks passed).',
    });
  } else {
    aiSummary = {
      status: "healthy",
      task: "daily_check",
      note: "Harmless task completed in offline demo mode using placeholder secrets.",
    };
  }

  return { githubStatus, aiSummary };
}

async function main() {
  const config = loadConfig();
  const agentKey = resolveApiKeyForMode(config, "agent");
  const client = new OneclawClient({
    baseUrl: config.baseUrl,
    apiKey: agentKey,
    agentId: config.agentId,
    mode: "agent",
  });
  client.registerExitCounter();

  printBanner("Good Agent: Normal Least-Privilege Run");

  console.log(color.dim(`Agent ID : ${config.agentId}`));
  console.log(color.dim(`Vault ID : ${config.vaultId}`));
  console.log(
    color.dim(
      `Tx Guard : network=${config.network}, ENABLE_TX=${config.enableTx} (dry-run)`
    )
  );
  console.log("");

  console.log(color.cyan("[1/2] Fetching only authorized working secrets..."));
  const geminiSecret = await client.getSecret(
    config.vaultId,
    config.geminiSecretPath
  );
  console.log(
    `  ${color.green("READ")} ${config.geminiSecretPath} -> ${maskSecret(geminiSecret.value)}`
  );

  const githubSecret = await client.getSecret(
    config.vaultId,
    config.githubSecretPath
  );
  console.log(
    `  ${color.green("READ")} ${config.githubSecretPath} -> ${maskSecret(githubSecret.value)}`
  );

  // Confirm in-memory secret cache works on repeat read (0 extra API calls)
  await client.getSecret(config.vaultId, config.geminiSecretPath);

  console.log(color.cyan("\n[2/2] Running harmless task..."));
  const result = await runHarmlessTask(
    geminiSecret.value,
    githubSecret.value,
    config
  );
  console.log(`  GitHub : ${color.green(result.githubStatus)}`);
  console.log(`  Output : ${color.white(JSON.stringify(result.aiSummary))}`);
  console.log(
    color.green("\nGood agent finished cleanly. Honeytoken untouched.")
  );
}

main().catch((err) => {
  console.error(color.red(`\n[ERROR] ${err.message}`));
  process.exit(1);
});
