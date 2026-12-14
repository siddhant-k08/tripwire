import { existsSync, readFileSync, writeFileSync } from "node:fs";

const MAX_SEEN_IDS = 500;
const DEFAULT_LOOKBACK_MS = 10 * 60 * 1000;

/**
 * Create a fresh cursor payload anchored at the given timestamp.
 * @param {string} [timestamp]
 */
export function createCursor(timestamp = new Date().toISOString()) {
  return {
    lastTimestamp: timestamp,
    seenIds: [],
  };
}

/**
 * Load the watch cursor from disk, or fall back to a 10-minute lookback window.
 * @param {string} cursorFile
 */
export function loadCursor(cursorFile) {
  const fallback = () =>
    createCursor(new Date(Date.now() - DEFAULT_LOOKBACK_MS).toISOString());

  if (!existsSync(cursorFile)) {
    return fallback();
  }
  try {
    const raw = JSON.parse(readFileSync(cursorFile, "utf8"));
    return {
      lastTimestamp:
        raw.lastTimestamp || new Date(Date.now() - DEFAULT_LOOKBACK_MS).toISOString(),
      seenIds: Array.isArray(raw.seenIds) ? raw.seenIds : [],
    };
  } catch {
    return fallback();
  }
}

/**
 * Persist the watch cursor with a bounded seen-ID history.
 * @param {string} cursorFile
 * @param {{ lastTimestamp: string, seenIds: string[] }} cursor
 */
export function saveCursor(cursorFile, cursor) {
  const payload = {
    lastTimestamp: cursor.lastTimestamp,
    seenIds: cursor.seenIds.slice(-MAX_SEEN_IDS),
  };
  writeFileSync(cursorFile, JSON.stringify(payload, null, 2) + "\n");
}
