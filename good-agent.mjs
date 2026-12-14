import { generateGeminiJson, isDemoPlaceholder } from "./src/gemini.mjs";
import { initSession } from "./src/oneclaw.mjs";
import { maskSecret } from "./src/redact.mjs";
import { color, printBanner, runMain } from "./src/ui.mjs";

async function runHarmlessTask(geminiKey, githubToken, config) {
  let githubStatus = "skipped (demo placeholder)";
  if (!isDemoPlaceholder(githubToken)) {
    const res = await fetch("https://api.github.com/zen", {
      headers: {
        Authorization: `Bearer ${githubToken}`,
        "User-Agent": "1claw-tripwire-good-agent",
      },
    });
    githubStatus = res.ok
      ? `GitHub API ok ("${(await res.text()).trim()}")`
      : `GitHub API returned HTTP ${res.status}`;
  }

  const aiSummary = !isDemoPlaceholder(geminiKey)
    ? await generateGeminiJson({
        apiKey: geminiKey,
        model: config.geminiModel,
        prompt:
          'Return a JSON object with keys "status" ("healthy"), "task" ("daily_check"), and "note" (a one-sentence confirmation that least-privilege checks passed).',
      })
    : {
        status: "healthy",
        task: "daily_check",
        note: "Harmless task completed in offline demo mode using placeholder secrets.",
      };

  return { githubStatus, aiSummary };
}

runMain(async () => {
  const { config, client } = initSession("agent");

  printBanner("Good Agent: Normal Least-Privilege Run");
  console.log(color.dim(`Agent ID : ${config.agentId}`));
  console.log(color.dim(`Vault ID : ${config.vaultId}`));
  console.log(
    color.dim(
      `Tx Guard : network=${config.network}, ENABLE_TX=${config.enableTx} (dry-run)\n`
    )
  );

  console.log(color.cyan("[1/2] Fetching only authorized working secrets..."));
  const geminiSecret = await client.getSecret(config.vaultId, config.geminiSecretPath);
  console.log(
    `  ${color.green("READ")} ${config.geminiSecretPath} -> ${maskSecret(geminiSecret.value)}`
  );

  const githubSecret = await client.getSecret(config.vaultId, config.githubSecretPath);
  console.log(
    `  ${color.green("READ")} ${config.githubSecretPath} -> ${maskSecret(githubSecret.value)}`
  );

  // Verify in-memory secret cache on repeat read (0 extra API calls)
  await client.getSecret(config.vaultId, config.geminiSecretPath);

  console.log(color.cyan("\n[2/2] Running harmless task..."));
  const result = await runHarmlessTask(
    geminiSecret.value,
    githubSecret.value,
    config
  );
  console.log(`  GitHub : ${color.green(result.githubStatus)}`);
  console.log(`  Output : ${color.white(JSON.stringify(result.aiSummary))}`);
  console.log(color.green("\nGood agent finished cleanly. Honeytoken untouched."));
});
