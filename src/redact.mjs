const registeredSecrets = new Set();

/**
 * Register a secret value in memory so sanitizeText() can scrub it from logs/errors.
 * @param {string | undefined | null} value
 */
export function registerSecret(value) {
  if (typeof value === "string" && value.length >= 6) {
    registeredSecrets.add(value);
  }
}

/**
 * Mask a secret value for safe terminal display.
 * Honeytokens are always completely redacted.
 * @param {string | undefined | null} value
 * @param {{ isHoneytoken?: boolean }} [options]
 * @returns {string}
 */
export function maskSecret(value, options = {}) {
  if (options.isHoneytoken) {
    return "[REDACTED-HONEYTOKEN]";
  }
  if (typeof value !== "string" || value.length === 0) {
    return "[EMPTY]";
  }
  if (value.length <= 10) {
    return "***[MASKED]***";
  }
  return `${value.slice(0, 4)}...${value.slice(-4)} (len:${value.length})`;
}

/**
 * Scrub any registered secret values from arbitrary text.
 * @param {string} text
 * @returns {string}
 */
export function sanitizeText(text) {
  if (typeof text !== "string") {
    return String(text ?? "");
  }
  let safe = text;
  for (const secret of registeredSecrets) {
    if (safe.includes(secret)) {
      safe = safe.split(secret).join("[REDACTED]");
    }
  }
  return safe;
}
