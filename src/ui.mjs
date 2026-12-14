const useColor =
  process.env.NO_COLOR === undefined &&
  process.env.TERM !== "dumb";

const wrap = (code, text) =>
  useColor ? `\x1b[${code}m${text}\x1b[0m` : String(text);

export const color = {
  red: (t) => wrap("91", t),
  white: (t) => wrap("97", t),
  green: (t) => wrap("92", t),
  amber: (t) => wrap("93", t),
  cyan: (t) => wrap("96", t),
  dim: (t) => wrap("90", t),
  bold: (t) => wrap("1", t),
  bgRedWhite: (t) => wrap("41;97;1", t),
  bgAmberBlack: (t) => wrap("43;30;1", t),
  bgGreenBlack: (t) => wrap("42;30;1", t),
};

/**
 * Print the ASCII 1Claw banner (red "1", white "Claw") with a subtitle.
 * @param {string} subtitle
 */
export function printBanner(subtitle) {
  const lines = [
    ["  __   ", "  ____ _                 "],
    [" /_ |  ", " / ___| | __ ___      __ "],
    ["  | |  ", "| |   | |/ _` \\ \\ /\\ / / "],
    ["  | |  ", "| |___| | (_| |\\ V  V /  "],
    ["  |_|  ", " \\____|_|\\__,_| \\_/\\_/   "],
  ];

  console.log("");
  for (const [onePart, clawPart] of lines) {
    console.log(
      `${color.red(color.bold(onePart))}${color.white(color.bold(clawPart))}`
    );
  }
  console.log(
    `  ${color.bold("TRIPWIRE")} ${color.dim("|")} ${color.cyan(subtitle)}`
  );
  console.log(color.dim("  " + "-".repeat(52)));
}

/**
 * Print a color-coded audit/risk timeline entry.
 * @param {"ALLOWED" | "DENIED" | "HONEYTOKEN"} level
 * @param {string} timestamp
 * @param {string} actor
 * @param {string} path
 * @param {string} detail
 */
export function printTimelineEvent(level, timestamp, actor, path, detail) {
  const ts = color.dim(timestamp || "unknown-time");
  const actorTag = color.cyan(actor || "unknown-actor");
  const pathTag = color.bold(path || "(unknown path)");

  if (level === "HONEYTOKEN") {
    console.log(
      `${color.bgRedWhite(" HONEYTOKEN ")} ${ts} ${actorTag} -> ${color.red(pathTag)} ${color.red(detail)}`
    );
  } else if (level === "DENIED") {
    console.log(
      `${color.bgAmberBlack(" DENIED     ")} ${ts} ${actorTag} -> ${color.amber(pathTag)} ${color.amber(detail)}`
    );
  } else {
    console.log(
      `${color.bgGreenBlack(" ALLOWED    ")} ${ts} ${actorTag} -> ${color.green(pathTag)} ${color.dim(detail)}`
    );
  }
}

/**
 * Run an async CLI entrypoint with uniform top-level error handling.
 * @param {() => Promise<void>} fn
 */
export function runMain(fn) {
  fn().catch((err) => {
    console.error(color.red(`\n[ERROR] ${err.message}`));
    process.exit(1);
  });
}
