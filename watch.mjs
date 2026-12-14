import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { loadConfig } from "./lib/env.mjs";
import { isDemoPlaceholder } from "./lib/gemini.mjs";
import { OneclawClient, resolveApiKeyForMode } from "./lib/oneclaw.mjs";
import { registerSecret, sanitizeText } from "./lib/redact.mjs";
import { color, printBanner, printTimelineEvent } from "./lib/ui.mjs";

const MIN_POLL_SECONDS = 60;
const MAX_SEEN_IDS = 500;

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

function loadCursor(cursorFile) {
  if (!existsSync(cursorFile)) {
    return {
      lastTimestamp: new Date(Date.now() - 10 * 60 * 1000).toISOString(),
      seenIds: [],
    };
  }
  try {
    const raw = JSON.parse(readFileSync(cursorFile, "utf8"));
    return {
      lastTimestamp:
        raw.lastTimestamp || new Date(Date.now() - 10 * 60 * 1000).toISOString(),
      seenIds: Array.isArray(raw.seenIds) ? raw.seenIds : [],
    };
  } catch {
    return {
      lastTimestamp: new Date(Date.now() - 10 * 60 * 1000).toISOString(),
      seenIds: [],
    };
  }
}

function saveCursor(cursorFile, cursor) {
  const trimmed = {
    lastTimestamp: cursor.lastTimestamp,
    seenIds: cursor.seenIds.slice(-MAX_SEEN_IDS),
  };
  writeFileSync(cursorFile, JSON.stringify(trimmed, null, 2) + "\n");
}

function getEventTime(ev) {
  return ev.timestamp || ev.occurred_at || ev.created_at || "";
}

function getEventMeta(ev) {
  return ev.metadata || ev.details || ev.payload || {};
}

function getEventPath(ev) {
  const meta = getEventMeta(ev);
  return (
    meta.path ||
    meta.secret_path ||
    meta.secretPath ||
    ev.resource_id ||
    ""
  );
}

/**
 * Post a red Discord embed for a triggered honeytoken.
 * @param {string} webhookUrl
 * @param {{ agentId: string, path: string, time: string, detail: string }} hit
 */
async function sendDiscordAlert(webhookUrl, hit) {
  registerSecret(webhookUrl);

  if (isDemoPlaceholder(webhookUrl) || !webhookUrl.startsWith("https://")) {
    console.log(
      color.amber(
        `  [WARN] ${hit.path}: Discord webhook at alerts/discord is a placeholder or not https://; skipping webhook POST.`
      )
    );
    return false;
  }

  const embed = {
    title: "HONEYTOKEN TRIGGERED",
    description:
      "A canary secret was accessed or probed. Treat the principal as compromised and rotate exposed credentials.",
    color: 0xef4444,
    fields: [
      { name: "Agent ID", value: `\`${hit.agentId}\``, inline: false },
      { name: "Path", value: `\`${hit.path}\``, inline: true },
      { name: "Time", value: hit.time || new Date().toISOString(), inline: true },
      { name: "Signal", value: hit.detail, inline: false },
    ],
    timestamp: hit.time || new Date().toISOString(),
  };

  const res = await fetch(webhookUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: "1Claw Tripwire",
      embeds: [embed],
    }),
  });

  if (!res.ok) {
    const text = sanitizeText(await res.text());
    throw new Error(`Discord webhook returned HTTP ${res.status}: ${text}`);
  }
  return true;
}

/**
 * Execute one audit + risk check cycle since the stored cursor.
 * @param {OneclawClient} client
 * @param {object} config
 */
async function runCheckCycle(client, config) {
  const cursor = loadCursor(config.cursorFile);
  const seenSet = new Set(cursor.seenIds);

  console.log(
    color.dim(
      `\n[Check] Querying audit + risk events since ${cursor.lastTimestamp}...`
    )
  );

  const [auditEvents, riskEvents] = await Promise.all([
    client.queryAuditEvents({
      from: cursor.lastTimestamp,
      limit: 100,
    }),
    client.listRiskEvents({
      limit: 25,
    }),
  ]);

  const timeline = [];
  const honeytokenHits = [];
  let newestTimestamp = cursor.lastTimestamp;

  // Process audit events
  for (const ev of auditEvents) {
    if (!ev?.id || seenSet.has(ev.id)) {
      continue;
    }
    seenSet.add(ev.id);

    const ts = getEventTime(ev);
    if (ts && ts > newestTimestamp) {
      newestTimestamp = ts;
    }

    const path = getEventPath(ev);
    const actor = `${ev.actor_type || "principal"}:${ev.actor_id || "unknown"}`;

    if (
      path === config.honeytokenPath &&
      (ev.action === "secret.read" ||
        ev.action === "policy.denied" ||
        ev.action === "secret.share")
    ) {
      const hit = {
        level: "HONEYTOKEN",
        time: ts,
        actor,
        agentId: ev.actor_id || config.agentId,
        path,
        detail: `(${ev.action} on canary secret)`,
      };
      timeline.push(hit);
      honeytokenHits.push(hit);
    } else if (ev.action === "policy.denied") {
      timeline.push({
        level: "DENIED",
        time: ts,
        actor,
        agentId: ev.actor_id || config.agentId,
        path,
        detail: `(${ev.action})`,
      });
    } else if (ev.action === "secret.read") {
      timeline.push({
        level: "ALLOWED",
        time: ts,
        actor,
        agentId: ev.actor_id || config.agentId,
        path,
        detail: `(${ev.action})`,
      });
    }
  }

  // Process Risk Engine events (honeytoken_access) since cursor timestamp
  for (const rev of riskEvents) {
    if (!rev?.id) {
      continue;
    }
    const riskSeenKey = `risk:${rev.id}`;
    if (seenSet.has(riskSeenKey)) {
      continue;
    }
    const ts = getEventTime(rev);
    if (ts && ts < cursor.lastTimestamp) {
      continue;
    }
    seenSet.add(riskSeenKey);
    if (ts && ts > newestTimestamp) {
      newestTimestamp = ts;
    }

    const payload = rev.payload || {};
    const path = payload.secret_path || payload.path || config.honeytokenPath;
    const isHoneytoken =
      rev.event_type === "honeytoken_access" ||
      (rev.severity === "critical" && path === config.honeytokenPath);

    if (isHoneytoken) {
      // Avoid duplicating if audit already captured this exact honeytoken hit
      const alreadyFromAudit = honeytokenHits.some(
        (h) =>
          h.agentId === rev.principal_id &&
          h.path === path &&
          Math.abs(Date.parse(h.time || 0) - Date.parse(ts || 0)) < 5000
      );
      const hit = {
        level: "HONEYTOKEN",
        time: ts,
        actor: `${rev.principal_type || "agent"}:${rev.principal_id || "unknown"}`,
        agentId: rev.principal_id || config.agentId,
        path,
        detail: `(risk_engine: ${rev.event_type}, severity=${rev.severity || "critical"})`,
      };
      if (!alreadyFromAudit) {
        timeline.push(hit);
        honeytokenHits.push(hit);
      }
    }
  }

  // Sort chronologically for clean terminal timeline
  timeline.sort((a, b) => String(a.time).localeCompare(String(b.time)));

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
          color.red(
            `  [DISCORD SENT] Red embed posted for ${hit.agentId} on ${hit.path}`
          )
        );
      }
    }
  } else if (deniedCount > 0) {
    console.log(
      color.amber(
        `\n[WARN] ${deniedCount} denied read(s) observed, no honeytoken hits.`
      )
    );
  } else {
    console.log(
      color.green("\n[QUIET] No honeytoken hits or denied reads. All clear.")
    );
  }

  saveCursor(config.cursorFile, {
    lastTimestamp: newestTimestamp,
    seenIds: Array.from(seenSet),
  });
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

  printBanner(
    pollIntervalSec
      ? `Watch: Polling Audit & Risk Log every ${pollIntervalSec}s`
      : "Watch: Single-Pass Audit & Risk Check"
  );

  await runCheckCycle(client, config);

  if (pollIntervalSec !== null) {
    console.log(
      color.dim(
        `\nPolling active (every ${pollIntervalSec}s). Press Ctrl+C to stop.`
      )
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
}

main().catch((err) => {
  console.error(color.red(`\n[ERROR] ${err.message}`));
  process.exit(1);
});
