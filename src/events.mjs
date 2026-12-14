const DEDUP_WINDOW_MS = 5000;
const HONEYTOKEN_AUDIT_ACTIONS = new Set([
  "secret.read",
  "policy.denied",
  "secret.share",
]);

function getEventTime(ev) {
  return ev.timestamp || ev.occurred_at || ev.created_at || "";
}

function getAuditPath(ev) {
  const meta = ev.metadata || ev.details || {};
  return meta.path || meta.secret_path || meta.secretPath || ev.resource_id || "";
}

/**
 * Classify unseen audit and Risk Engine events into ALLOWED, DENIED, and HONEYTOKEN entries.
 *
 * @param {{
 *   auditEvents: object[],
 *   riskEvents: object[],
 *   honeytokenPath: string,
 *   agentId: string,
 *   cursor: { lastTimestamp: string, seenIds: string[] }
 * }} params
 * @returns {{
 *   timeline: Array<{ level: "ALLOWED" | "DENIED" | "HONEYTOKEN", time: string, actor: string, agentId: string, path: string, detail: string }>,
 *   honeytokenHits: Array<{ level: "HONEYTOKEN", time: string, actor: string, agentId: string, path: string, detail: string }>,
 *   nextCursor: { lastTimestamp: string, seenIds: string[] }
 * }}
 */
export function classifyEvents({
  auditEvents,
  riskEvents,
  honeytokenPath,
  agentId,
  cursor,
}) {
  const seenSet = new Set(cursor.seenIds);
  const timeline = [];
  const honeytokenHits = [];
  let newestTimestamp = cursor.lastTimestamp;

  for (const ev of auditEvents) {
    if (!ev?.id || seenSet.has(ev.id)) {
      continue;
    }
    seenSet.add(ev.id);

    const ts = getEventTime(ev);
    if (ts && ts > newestTimestamp) {
      newestTimestamp = ts;
    }

    const path = getAuditPath(ev);
    const actorId = ev.actor_id || agentId;
    const actor = `${ev.actor_type || "principal"}:${ev.actor_id || "unknown"}`;

    if (path === honeytokenPath && HONEYTOKEN_AUDIT_ACTIONS.has(ev.action)) {
      const hit = {
        level: "HONEYTOKEN",
        time: ts,
        actor,
        agentId: actorId,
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
        agentId: actorId,
        path,
        detail: `(${ev.action})`,
      });
    } else if (ev.action === "secret.read") {
      timeline.push({
        level: "ALLOWED",
        time: ts,
        actor,
        agentId: actorId,
        path,
        detail: `(${ev.action})`,
      });
    }
  }

  for (const rev of riskEvents) {
    if (!rev?.id) {
      continue;
    }
    const riskKey = `risk:${rev.id}`;
    if (seenSet.has(riskKey)) {
      continue;
    }

    const ts = getEventTime(rev);
    if (ts && ts < cursor.lastTimestamp) {
      continue;
    }

    seenSet.add(riskKey);
    if (ts && ts > newestTimestamp) {
      newestTimestamp = ts;
    }

    const payload = rev.payload || {};
    const path = payload.secret_path || payload.path || honeytokenPath;
    const isHoneytoken =
      rev.event_type === "honeytoken_access" ||
      (rev.severity === "critical" && path === honeytokenPath);

    if (!isHoneytoken) {
      continue;
    }

    const principalId = rev.principal_id || agentId;
    const alreadyCaptured = honeytokenHits.some(
      (h) =>
        h.agentId === principalId &&
        h.path === path &&
        Math.abs(Date.parse(h.time || 0) - Date.parse(ts || 0)) < DEDUP_WINDOW_MS
    );

    if (!alreadyCaptured) {
      const hit = {
        level: "HONEYTOKEN",
        time: ts,
        actor: `${rev.principal_type || "agent"}:${rev.principal_id || "unknown"}`,
        agentId: principalId,
        path,
        detail: `(risk_engine: ${rev.event_type}, severity=${rev.severity || "critical"})`,
      };
      timeline.push(hit);
      honeytokenHits.push(hit);
    }
  }

  timeline.sort((a, b) => String(a.time).localeCompare(String(b.time)));

  return {
    timeline,
    honeytokenHits,
    nextCursor: {
      lastTimestamp: newestTimestamp,
      seenIds: Array.from(seenSet),
    },
  };
}
