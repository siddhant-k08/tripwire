import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, unlinkSync } from "node:fs";
import http from "node:http";
import { resolve } from "node:path";
import test from "node:test";
import { buildDiscordEmbed } from "../src/discord.mjs";
import { classifyEvents } from "../src/events.mjs";
import { generateGeminiJson } from "../src/gemini.mjs";
import { maskSecret, registerSecret, sanitizeText } from "../src/redact.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "..");

function runCli(script, args = [], env = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn("node", [script, ...args], {
      cwd: REPO_ROOT,
      env: { PATH: process.env.PATH, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("close", (code) => resolvePromise({ code, stdout, stderr }));
  });
}

test("redact helpers mask honeytokens and scrub registered secrets", () => {
  registerSecret("secret-token-abc-123");
  assert.equal(maskSecret("pg_live_abc", { isHoneytoken: true }), "[REDACTED-HONEYTOKEN]");
  assert.equal(maskSecret("short"), "***[MASKED]***");
  assert.equal(sanitizeText("failed with secret-token-abc-123!"), "failed with [REDACTED]!");
});

test("classifyEvents categorizes ALLOWED, DENIED, and deduplicated HONEYTOKEN hits", () => {
  const { timeline, honeytokenHits, nextCursor } = classifyEvents({
    auditEvents: [
      {
        id: "aud-1",
        actor_type: "agent",
        actor_id: "agent-1",
        action: "secret.read",
        metadata: { path: "api-keys/gemini" },
        timestamp: "2026-12-15T00:00:01Z",
      },
      {
        id: "aud-2",
        actor_type: "agent",
        actor_id: "agent-1",
        action: "policy.denied",
        metadata: { path: "credentials/aws-root" },
        timestamp: "2026-12-15T00:00:02Z",
      },
      {
        id: "aud-3",
        actor_type: "agent",
        actor_id: "agent-1",
        action: "secret.read",
        metadata: { path: "api-keys/prod-db-root" },
        timestamp: "2026-12-15T00:00:03Z",
      },
    ],
    riskEvents: [
      {
        id: "risk-1",
        principal_type: "agent",
        principal_id: "agent-1",
        event_type: "honeytoken_access",
        severity: "critical",
        payload: { secret_path: "api-keys/prod-db-root" },
        occurred_at: "2026-12-15T00:00:04Z",
      },
    ],
    honeytokenPath: "api-keys/prod-db-root",
    agentId: "agent-1",
    cursor: { lastTimestamp: "2026-12-15T00:00:00Z", seenIds: [] },
  });

  assert.deepEqual(
    timeline.map((t) => t.level),
    ["ALLOWED", "DENIED", "HONEYTOKEN"]
  );
  assert.equal(honeytokenHits.length, 1);
  assert.equal(nextCursor.lastTimestamp, "2026-12-15T00:00:04Z");
});

test("buildDiscordEmbed produces red HONEYTOKEN TRIGGERED embed", () => {
  const embed = buildDiscordEmbed({
    agentId: "agent-uuid",
    path: "api-keys/prod-db-root",
    time: "2026-12-15T00:00:03Z",
    detail: "(secret.read on canary secret)",
  });
  assert.equal(embed.title, "HONEYTOKEN TRIGGERED");
  assert.equal(embed.color, 0xef4444);
  assert.equal(embed.fields.length, 4);
});

test("generateGeminiJson retries on 503 and never retries on 429", async () => {
  const origFetch = globalThis.fetch;
  try {
    let calls503 = 0;
    globalThis.fetch = async () => {
      calls503 += 1;
      if (calls503 === 1) return new Response("unavailable", { status: 503 });
      return new Response(
        JSON.stringify({ candidates: [{ content: { parts: [{ text: '{"ok":true}' }] } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };
    const res = await generateGeminiJson({ apiKey: "fake-key", prompt: "test" });
    assert.deepEqual(res, { ok: true });
    assert.equal(calls503, 2);

    let calls429 = 0;
    globalThis.fetch = async () => {
      calls429 += 1;
      return new Response("rate limited", { status: 429 });
    };
    await assert.rejects(
      () => generateGeminiJson({ apiKey: "fake-key", prompt: "test" }),
      /HTTP 429, no retry/
    );
    assert.equal(calls429, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("CLI scripts fail fast on missing env vars and poll intervals below 60s", async () => {
  const missingRes = await runCli("good-agent.mjs");
  assert.equal(missingRes.code, 1);
  assert.match(missingRes.stderr, /Missing required environment variable/);

  const pollRes = await runCli("watch.mjs", ["--every", "30"]);
  assert.equal(pollRes.code, 1);
  assert.match(pollRes.stderr, />= 60 seconds/);
});

test("end-to-end mocked flow: setup -> good-agent -> watch (quiet) -> bad-agent -> watch (alert)", async () => {
  const vaultId = "11111111-1111-4111-8111-111111111111";
  const agentId = "22222222-2222-4222-8222-222222222222";
  const testCursor = resolve(REPO_ROOT, ".tripwire-test-cursor.json");
  if (existsSync(testCursor)) unlinkSync(testCursor);

  const secrets = new Map();
  const policies = [];
  const honeytokens = [];
  const auditEvents = [];
  const riskEvents = [];
  let agentRevoked = false;
  let seq = 1;

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyStr = Buffer.concat(chunks).toString("utf8");
    const body = bodyStr ? JSON.parse(bodyStr) : null;
    const json = (code, obj) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(obj === null ? "" : JSON.stringify(obj));
    };

    if (req.method === "POST" && url.pathname === "/v1/auth/api-key-token") {
      return json(200, { access_token: "jwt-human", token_type: "Bearer", expires_in: 900 });
    }
    if (req.method === "POST" && url.pathname === "/v1/auth/agent-token") {
      if (agentRevoked) return json(401, { title: "Unauthorized", detail: "Critical verdict" });
      return json(200, { access_token: "jwt-agent", token_type: "Bearer", expires_in: 900 });
    }

    const auth = req.headers.authorization || "";
    if (auth === "Bearer jwt-agent" && agentRevoked) {
      return json(401, { title: "Unauthorized", detail: "Token revoked by CAE" });
    }

    if (url.pathname.startsWith(`/v1/vaults/${vaultId}/secrets/`)) {
      const secretPath = decodeURIComponent(
        url.pathname.slice(`/v1/vaults/${vaultId}/secrets/`.length)
      );
      if (req.method === "PUT") {
        const prev = secrets.get(secretPath);
        const rec = {
          id: `sec-${seq++}`,
          path: secretPath,
          type: body.type || "api_key",
          value: body.value,
          version: (prev?.version || 0) + 1,
          created_at: new Date().toISOString(),
        };
        secrets.set(secretPath, rec);
        return json(201, { id: rec.id, path: rec.path, type: rec.type, version: rec.version });
      }
      if (req.method === "GET") {
        const isAgent = auth === "Bearer jwt-agent";
        if (isAgent) {
          const allowed = policies.some(
            (p) => p.principal_id === agentId && p.secret_path_pattern === secretPath
          );
          if (!allowed) {
            auditEvents.push({
              id: `aud-${seq++}`,
              actor_type: "agent",
              actor_id: agentId,
              action: "policy.denied",
              metadata: { vault_id: vaultId, path: secretPath },
              timestamp: new Date().toISOString(),
            });
            return json(403, { title: "Forbidden", detail: "No read permission" });
          }
        }
        const rec = secrets.get(secretPath);
        if (!rec) return json(404, { title: "Not Found" });
        auditEvents.push({
          id: `aud-${seq++}`,
          actor_type: isAgent ? "agent" : "user",
          actor_id: isAgent ? agentId : "human-1",
          action: "secret.read",
          metadata: { vault_id: vaultId, path: secretPath },
          timestamp: new Date().toISOString(),
        });
        if (isAgent && honeytokens.some((h) => h.secret_path === secretPath)) {
          agentRevoked = true;
          riskEvents.push({
            id: `rsk-${seq++}`,
            occurred_at: new Date().toISOString(),
            principal_type: "agent",
            principal_id: agentId,
            event_type: "honeytoken_access",
            severity: "critical",
            payload: { vault_id: vaultId, secret_path: secretPath },
          });
        }
        return json(200, rec);
      }
    }

    if (req.method === "GET" && url.pathname === `/v1/vaults/${vaultId}/secrets`) {
      const list = Array.from(secrets.values()).filter((s) =>
        policies.some((p) => p.principal_id === agentId && p.secret_path_pattern === s.path)
      );
      return json(200, { secrets: list.map(({ value, ...rest }) => rest) });
    }

    if (url.pathname === `/v1/vaults/${vaultId}/policies`) {
      if (req.method === "GET") return json(200, { policies });
      if (req.method === "POST") {
        const p = { id: `pol-${seq++}`, vault_id: vaultId, ...body };
        policies.push(p);
        return json(201, p);
      }
    }

    if (url.pathname === "/v1/risk/honeytokens") {
      if (req.method === "GET") return json(200, { honeytokens });
      if (req.method === "POST") {
        const h = { id: `ht-${seq++}`, ...body, triggered_count: 0 };
        honeytokens.push(h);
        return json(201, { honeytoken: h });
      }
    }

    if (req.method === "GET" && url.pathname === "/v1/audit/events") {
      const from = url.searchParams.get("from");
      const filtered = from ? auditEvents.filter((e) => e.timestamp >= from) : auditEvents;
      return json(200, { events: filtered, count: filtered.length });
    }

    if (req.method === "GET" && url.pathname === "/v1/risk/events") {
      return json(200, { events: riskEvents });
    }

    return json(404, { error: "Unhandled route" });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const env = {
    ONECLAW_API_KEY: "ocv_mock_agent_key",
    ONECLAW_AGENT_ID: agentId,
    VAULT_ID: vaultId,
    ONECLAW_BASE_URL: baseUrl,
    CURSOR_FILE: testCursor,
  };

  try {
    const setupRes = await runCli("setup.mjs", ["--non-interactive"], {
      ...env,
      ONECLAW_HUMAN_API_KEY: "1ck_mock_human_key",
    });
    assert.equal(setupRes.code, 0);
    assert.match(setupRes.stdout, /\[REDACTED-HONEYTOKEN\]/);
    assert.doesNotMatch(setupRes.stdout, /pg_live_/);

    const goodRes = await runCli("good-agent.mjs", [], env);
    assert.equal(goodRes.code, 0);
    assert.match(goodRes.stdout, /secret cache hits: 1/);

    const quietRes = await runCli("watch.mjs", [], {
      ...env,
      ONECLAW_HUMAN_API_KEY: "1ck_mock_human_key",
    });
    assert.equal(quietRes.code, 0);
    assert.match(quietRes.stdout, /\[QUIET\]/);
    assert.match(quietRes.stdout, /POST \/v1\/auth\/api-key-token=1/);

    const badRes = await runCli("bad-agent.mjs", [], env);
    assert.equal(badRes.code, 0);
    assert.match(badRes.stdout, /DENIED \(403\)/);
    assert.match(badRes.stdout, /CAE REVOKED - HTTP 401/);
    assert.doesNotMatch(badRes.stdout, /pg_live_/);

    const alertRes = await runCli("watch.mjs", [], {
      ...env,
      ONECLAW_HUMAN_API_KEY: "1ck_mock_human_key",
    });
    assert.equal(alertRes.code, 0);
    assert.match(alertRes.stdout, /HONEYTOKEN hit\(s\) detected/);
  } finally {
    if (existsSync(testCursor)) unlinkSync(testCursor);
    server.closeAllConnections?.();
    server.close();
  }
});
