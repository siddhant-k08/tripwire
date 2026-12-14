import { isDemoPlaceholder } from "./gemini.mjs";
import { registerSecret, sanitizeText } from "./redact.mjs";
import { color } from "./ui.mjs";

const EMBED_COLOR_RED = 0xef4444;

/**
 * Build a Discord webhook embed payload for a triggered honeytoken.
 * @param {{ agentId: string, path: string, time: string, detail: string }} hit
 */
export function buildDiscordEmbed(hit) {
  const timestamp = hit.time || new Date().toISOString();
  return {
    title: "HONEYTOKEN TRIGGERED",
    description:
      "A canary secret was accessed or probed. Treat the principal as compromised and rotate exposed credentials.",
    color: EMBED_COLOR_RED,
    fields: [
      { name: "Agent ID", value: `\`${hit.agentId}\``, inline: false },
      { name: "Path", value: `\`${hit.path}\``, inline: true },
      { name: "Time", value: timestamp, inline: true },
      { name: "Signal", value: hit.detail, inline: false },
    ],
    timestamp,
  };
}

/**
 * Post a red Discord embed for a triggered honeytoken.
 * Skips gracefully when the stored webhook is a demo placeholder or non-HTTPS URL.
 * @param {string} webhookUrl
 * @param {{ agentId: string, path: string, time: string, detail: string }} hit
 * @returns {Promise<boolean>}
 */
export async function sendDiscordAlert(webhookUrl, hit) {
  registerSecret(webhookUrl);

  if (isDemoPlaceholder(webhookUrl) || !webhookUrl.startsWith("https://")) {
    console.log(
      color.amber(
        `  [WARN] ${hit.path}: Discord webhook at alerts/discord is a placeholder or not https://; skipping webhook POST.`
      )
    );
    return false;
  }

  const res = await fetch(webhookUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: "1Claw Tripwire",
      embeds: [buildDiscordEmbed(hit)],
    }),
  });

  if (!res.ok) {
    const text = sanitizeText(await res.text());
    throw new Error(`Discord webhook returned HTTP ${res.status}: ${text}`);
  }
  return true;
}
