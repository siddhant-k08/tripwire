import { loadConfig } from "./config.mjs";
import { registerSecret, sanitizeText } from "./redact.mjs";
import { color } from "./ui.mjs";

/**
 * Encode each segment of a slash-separated secret path while preserving slashes.
 * @param {string} secretPath
 * @returns {string}
 */
function encodeSecretPath(secretPath) {
  return secretPath
    .split("/")
    .filter(Boolean)
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

/**
 * Resolve the API key to use for either "human" (1ck_) or "agent" (ocv_) mode.
 * Fails fast with a clear message if the required key type is unavailable.
 * @param {object} config
 * @param {"human" | "agent"} mode
 * @returns {string}
 */
export function resolveApiKeyForMode(config, mode) {
  if (mode === "human") {
    const candidate = config.humanApiKey || config.apiKey;
    if (candidate.startsWith("1ck_")) {
      return candidate;
    }
    console.error(
      color.red(
        "\n[FATAL] This script requires a human personal API key (1ck_...) for vault setup, honeytokens, policies, or org audit queries."
      )
    );
    console.error(
      color.dim(
        "Your .env ONECLAW_API_KEY starts with 'ocv_' (agent key). Pass your human key on the command line without saving it to .env:\n" +
          "  ONECLAW_HUMAN_API_KEY=1ck_... node " +
          (process.argv[1]?.split("/").pop() || "script.mjs")
      )
    );
    process.exit(1);
  }

  const candidate = config.agentApiKey || config.apiKey;
  if (candidate.startsWith("ocv_")) {
    return candidate;
  }
  console.error(
    color.red(
      "\n[FATAL] This script runs as agent ONECLAW_AGENT_ID and requires an agent API key (ocv_...)."
    )
  );
  console.error(
    color.dim(
      "Your .env ONECLAW_API_KEY starts with '1ck_' (human key). Either put your agent key (ocv_...) in .env as ONECLAW_API_KEY, or pass it on the command line:\n" +
        "  ONECLAW_AGENT_API_KEY=ocv_... node " +
        (process.argv[1]?.split("/").pop() || "agent.mjs")
    )
  );
  process.exit(1);
}

/**
 * Load config, validate credentials for the given mode, create a client, and register exit stats.
 * @param {"human" | "agent"} mode
 */
export function initSession(mode) {
  const config = loadConfig();
  const apiKey = resolveApiKeyForMode(config, mode);
  const client = new OneclawClient({
    baseUrl: config.baseUrl,
    apiKey,
    agentId: mode === "agent" ? config.agentId : undefined,
    mode,
  });
  client.registerExitCounter();
  return { config, client };
}

export class OneclawApiError extends Error {
  /**
   * @param {number} status
   * @param {string} message
   * @param {object | null} [body]
   */
  constructor(status, message, body = null) {
    super(sanitizeText(message));
    this.name = "OneclawApiError";
    this.status = status;
    this.body = body;
  }
}

/**
 * Lightweight 1Claw REST API client with in-memory JWT + secret caching and request counting.
 */
export class OneclawClient {
  /**
   * @param {{ baseUrl: string, apiKey: string, agentId?: string, mode: "human" | "agent" }} opts
   */
  constructor({ baseUrl, apiKey, agentId, mode }) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = apiKey;
    this.agentId = agentId;
    this.mode = mode;

    registerSecret(apiKey);

    /** @type {{ token: string, expiresAtMs: number } | null} */
    this.jwtCache = null;
    /** @type {Promise<string> | null} */
    this._jwtPromise = null;
    /** @type {Map<string, object>} */
    this.secretCache = new Map();

    this.stats = {
      totalRequests: 0,
      cachedJwtHits: 0,
      cachedSecretHits: 0,
      byEndpoint: {},
    };

    this._exitHookRegistered = false;
  }

  /**
   * Register a process exit handler that prints the 1Claw API request counter once.
   */
  registerExitCounter() {
    if (this._exitHookRegistered) {
      return;
    }
    this._exitHookRegistered = true;
    process.on("exit", () => {
      this.printRequestCounter();
    });
  }

  printRequestCounter() {
    const breakdown = Object.entries(this.stats.byEndpoint)
      .map(([k, v]) => `${k}=${v}`)
      .join(", ");
    console.log("");
    console.log(
      color.dim(
        `[1Claw] API requests this run: ${color.bold(String(this.stats.totalRequests))} ` +
          `(JWT cache hits: ${this.stats.cachedJwtHits}, secret cache hits: ${this.stats.cachedSecretHits})` +
          (breakdown ? ` | ${breakdown}` : "")
      )
    );
  }

  /**
   * Perform an HTTP request against the 1Claw API and count it.
   * @param {string} method
   * @param {string} path
   * @param {{ body?: object, auth?: boolean, tag?: string }} [options]
   */
  async _rawRequest(method, path, options = {}) {
    const { body, auth = true, tag } = options;
    const url = `${this.baseUrl}${path}`;
    const headers = { Accept: "application/json" };

    if (auth) {
      const token = await this.getJwt();
      headers.Authorization = `Bearer ${token}`;
    }
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    this.stats.totalRequests += 1;
    const metricKey = tag || `${method} ${path.split("?")[0]}`;
    this.stats.byEndpoint[metricKey] =
      (this.stats.byEndpoint[metricKey] || 0) + 1;

    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    if (res.status === 204) {
      return { status: 204, data: null };
    }

    const text = await res.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { raw: sanitizeText(text) };
      }
    }

    if (!res.ok) {
      const detail =
        parsed?.detail ||
        parsed?.message ||
        parsed?.title ||
        `HTTP ${res.status}`;
      throw new OneclawApiError(res.status, `${method} ${path}: ${detail}`, parsed);
    }

    return { status: res.status, data: parsed };
  }

  /**
   * Get a cached JWT or exchange credentials for a fresh one (deduplicates concurrent calls).
   * @returns {Promise<string>}
   */
  async getJwt() {
    const now = Date.now();
    if (this.jwtCache && now < this.jwtCache.expiresAtMs) {
      this.stats.cachedJwtHits += 1;
      return this.jwtCache.token;
    }

    if (this._jwtPromise) {
      this.stats.cachedJwtHits += 1;
      return this._jwtPromise;
    }

    const endpoint =
      this.mode === "human" ? "/v1/auth/api-key-token" : "/v1/auth/agent-token";
    const payload =
      this.mode === "human"
        ? { api_key: this.apiKey }
        : { agent_id: this.agentId, api_key: this.apiKey };

    this._jwtPromise = (async () => {
      const { data } = await this._rawRequest("POST", endpoint, {
        body: payload,
        auth: false,
        tag: `POST ${endpoint}`,
      });

      if (!data?.access_token) {
        throw new OneclawApiError(500, "Token response did not include access_token");
      }

      registerSecret(data.access_token);
      const expiresInSec = Number(data.expires_in) || 900;
      const ttlMs = Math.max(expiresInSec - 30, 10) * 1000;
      this.jwtCache = {
        token: data.access_token,
        expiresAtMs: Date.now() + ttlMs,
      };

      return data.access_token;
    })();

    try {
      return await this._jwtPromise;
    } finally {
      this._jwtPromise = null;
    }
  }

  /** PUT /v1/vaults/{vault_id}/secrets/{path} */
  async setSecret(vaultId, secretPath, value, opts = {}) {
    registerSecret(value);
    const encoded = encodeSecretPath(secretPath);
    const { data } = await this._rawRequest(
      "PUT",
      `/v1/vaults/${encodeURIComponent(vaultId)}/secrets/${encoded}`,
      {
        body: {
          type: opts.type || "api_key",
          value,
          ...(opts.metadata ? { metadata: opts.metadata } : {}),
        },
        tag: "PUT /secrets/{path}",
      }
    );
    return data;
  }

  /** GET /v1/vaults/{vault_id}/secrets/{path} */
  async getSecret(vaultId, secretPath, opts = {}) {
    const cacheKey = `${vaultId}:${secretPath}`;
    if (!opts.bypassCache && this.secretCache.has(cacheKey)) {
      this.stats.cachedSecretHits += 1;
      return this.secretCache.get(cacheKey);
    }

    const encoded = encodeSecretPath(secretPath);
    const { data } = await this._rawRequest(
      "GET",
      `/v1/vaults/${encodeURIComponent(vaultId)}/secrets/${encoded}`,
      { tag: "GET /secrets/{path}" }
    );

    if (data?.value) {
      registerSecret(data.value);
    }
    this.secretCache.set(cacheKey, data);
    return data;
  }

  /** GET /v1/vaults/{vault_id}/secrets?latest=true */
  async listSecrets(vaultId, prefix = "") {
    const params = new URLSearchParams({ latest: "true" });
    if (prefix) params.set("prefix", prefix);
    const { data } = await this._rawRequest(
      "GET",
      `/v1/vaults/${encodeURIComponent(vaultId)}/secrets?${params.toString()}`,
      { tag: "GET /secrets" }
    );
    return data?.secrets || [];
  }

  /** GET /v1/vaults/{vault_id}/policies */
  async listPolicies(vaultId) {
    const { data } = await this._rawRequest(
      "GET",
      `/v1/vaults/${encodeURIComponent(vaultId)}/policies`,
      { tag: "GET /policies" }
    );
    return data?.policies || [];
  }

  /** POST /v1/vaults/{vault_id}/policies */
  async createPolicy(vaultId, policy) {
    const { data } = await this._rawRequest(
      "POST",
      `/v1/vaults/${encodeURIComponent(vaultId)}/policies`,
      { body: policy, tag: "POST /policies" }
    );
    return data;
  }

  /** GET /v1/risk/honeytokens */
  async listHoneytokens() {
    const { data } = await this._rawRequest("GET", "/v1/risk/honeytokens", {
      tag: "GET /risk/honeytokens",
    });
    return data?.honeytokens || [];
  }

  /** POST /v1/risk/honeytokens */
  async createHoneytoken(vaultId, secretPath, notes) {
    const { data } = await this._rawRequest("POST", "/v1/risk/honeytokens", {
      body: { vault_id: vaultId, secret_path: secretPath, notes },
      tag: "POST /risk/honeytokens",
    });
    return data?.honeytoken || data;
  }

  /** GET /v1/risk/events */
  async listRiskEvents(opts = {}) {
    const params = new URLSearchParams();
    if (opts.severity) params.set("severity", opts.severity);
    if (opts.principalType) params.set("principal_type", opts.principalType);
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.offset) params.set("offset", String(opts.offset));
    const qs = params.toString();
    const { data } = await this._rawRequest(
      "GET",
      `/v1/risk/events${qs ? `?${qs}` : ""}`,
      { tag: "GET /risk/events" }
    );
    return data?.events || [];
  }

  /** GET /v1/audit/events */
  async queryAuditEvents(opts = {}) {
    const params = new URLSearchParams();
    if (opts.resourceId) params.set("resource_id", opts.resourceId);
    if (opts.actorId) params.set("actor_id", opts.actorId);
    if (opts.action) params.set("action", opts.action);
    if (opts.from) params.set("from", opts.from);
    if (opts.to) params.set("to", opts.to);
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.offset) params.set("offset", String(opts.offset));
    const qs = params.toString();
    const { data } = await this._rawRequest(
      "GET",
      `/v1/audit/events${qs ? `?${qs}` : ""}`,
      { tag: "GET /audit/events" }
    );
    return data?.events || [];
  }
}
