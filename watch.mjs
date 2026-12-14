import { parseArgs } from "node:util";
import { loadCursor, saveCursor } from "./src/cursor.mjs";
import { sendDiscordAlert } from "./src/discord.mjs";
import { classifyEvents } from "./src/events.mjs";
import { initSession } from "./src/oneclaw.mjs";
import { color, printBanner, printTimelineEvent, runMain } from "./src/ui.mjs";

const MIN_POLL_SECONDS = 60;

const { values: args } = parseArgs({
  options: {
    every: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
  strict: true,
});

if (args.help) {
  console.log(`Usage: node watch.mjs [options]

Options:
  --every <seconds>  Poll continuously at this interval (minimum: 60s, e.g. --every 120)
  -h, --help         Show this help message
`);
  process.exit(0);
}

let pollIntervalSec = null;
if (args.every !== undefined) {
  const parsed = Number(args.every);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < MIN_POLL_SECONDS) {
    console.error(
      color.red(
        `\n[FATAL] --every must be an integer >= ${MIN_POLL_SECONDS} seconds to protect your 1Claw quota (got "${args.every}").`
      )
    );
    process.exit(1);
  }
  pollIntervalSec = parsed;
}

async function runCheckCycle(client, config) {
  const cursor = loadCursor(config.cursorFile);
  console.log(
    color.dim(`\n[Check] Querying audit + risk events since ${cursor.lastTimestamp}...`)
  );

  const [auditEvents, riskEvents] = await Promise.all([
    client.queryAuditEvents({ from: cursor.lastTimestamp, limit: 100 }),
    client.listRiskEvents({ limit: 25 }),
  ]);

  const { timeline, honeytokenHits, nextCursor } = classifyEvents({
    auditEvents,
    riskEvents,
    honeytokenPath: config.honeytokenPath,
    agentId: config.agentId,
    cursor,
  });

  if (timeline.length === 0) {
    console.log(color.dim("  No new secret read or policy events since last check."));
  } else {
    console.log("");
    for (const entry of timeline) {
      printTimelineEvent(
        entry.level,
        entry.time,
        entry.actor,
        entry.path,
        entry.detail
      );
    }
  }

  const deniedCount = timeline.filter((e) => e.level === "DENIED").length;

  if (honeytokenHits.length > 0) {
    console.log(
      color.red(
        `\n[ALERT] ${honeytokenHits.length} HONEYTOKEN hit(s) detected! Fetching Discord webhook from vault (${config.discordSecretPath})...`
      )
    );
    const discordSecret = await client.getSecret(
      config.vaultId,
      config.discordSecretPath
    );
    for (const hit of honeytokenHits) {
      const sent = await sendDiscordAlert(discordSecret.value, hit);
      if (sent) {
        console.log(
          color.red(`  [DISCORD SENT] Red embed posted for ${hit.agentId} on ${hit.path}`)
        );
      }
    }
  } else if (deniedCount > 0) {
    console.log(
      color.amber(`\n[WARN] ${deniedCount} denied read(s) observed, no honeytoken hits.`)
    );
  } else {
    console.log(color.green("\n[QUIET] No honeytoken hits or denied reads. All clear."));
  }

  saveCursor(config.cursorFile, nextCursor);
}

runMain(async () => {
  const { config, client } = initSession("human");

  printBanner(
    pollIntervalSec
      ? `Watch: Polling Audit & Risk Log every ${pollIntervalSec}s`
      : "Watch: Single-Pass Audit & Risk Check"
  );

  await runCheckCycle(client, config);

  if (pollIntervalSec !== null) {
    console.log(
      color.dim(`\nPolling active (every ${pollIntervalSec}s). Press Ctrl+C to stop.`)
    );
    let running = false;
    const timer = setInterval(async () => {
      if (running) return;
      running = true;
      try {
        await runCheckCycle(client, config);
      } catch (err) {
        console.error(color.red(`[POLL ERROR] ${err.message}`));
      } finally {
        running = false;
      }
    }, pollIntervalSec * 1000);

    process.on("SIGINT", () => {
      clearInterval(timer);
      console.log(color.dim("\nStopped watch loop."));
      process.exit(0);
    });
  }
});
