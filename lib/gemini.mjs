import { registerSecret, sanitizeText } from "./redact.mjs";

const RETRYABLE_STATUSES = new Set([500, 503]);

/**
 * Call Gemini (gemini-3.1-flash-lite) requesting strict JSON output.
 * Retries ONLY on HTTP 500 or 503. Never retries on 429 or 4xx.
 *
 * @param {{ apiKey: string, model?: string, prompt: string, maxRetries?: number }} opts
 * @returns {Promise<object>}
 */
export async function generateGeminiJson({
  apiKey,
  model = "gemini-3.1-flash-lite",
  prompt,
  maxRetries = 2,
}) {
  registerSecret(apiKey);

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    model
  )}:generateContent?key=${encodeURIComponent(apiKey)}`;

  const payload = {
    contents: [{ role: "user", parts: [{ text: prompt }] }],
    generationConfig: {
      responseMimeType: "application/json",
      temperature: 0.2,
    },
  };

  let attempt = 0;
  while (true) {
    attempt += 1;
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (res.ok) {
      const data = await res.json();
      const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || "{}";
      return JSON.parse(text);
    }

    const errText = sanitizeText(await res.text());
    if (res.status === 429) {
      throw new Error(`Gemini rate limit (HTTP 429, no retry): ${errText}`);
    }

    if (RETRYABLE_STATUSES.has(res.status) && attempt <= maxRetries) {
      const delayMs = 500 * Math.pow(2, attempt - 1);
      await new Promise((r) => setTimeout(r, delayMs));
      continue;
    }

    throw new Error(`Gemini API failed (HTTP ${res.status}): ${errText}`);
  }
}

/**
 * Check if a stored API key is a demo placeholder rather than a real credential.
 * @param {string} value
 * @returns {boolean}
 */
export function isDemoPlaceholder(value) {
  if (!value) return true;
  return (
    value.startsWith("demo-") ||
    value.startsWith("placeholder-") ||
    value === "replace-me"
  );
}
