/**
 * LogicMonitor behind an API gateway (Azure API Management, IBM API Connect, ...).
 *
 * The gateway publishes LogicMonitor's REST API under its own URL and holds
 * LogicMonitor's credential itself. The server signs in to the gateway instead:
 *
 * - key header only (LM_AUTH_HEADER, e.g. "Ocp-Apim-Subscription-Key: <key>"):
 *   every request carries that header and no LogicMonitor bearer token;
 * - token sign-in (LM_GATEWAY_TOKEN_URL, LM_GATEWAY_USERNAME, LM_GATEWAY_PASSWORD),
 *   the IBM API Connect pattern: the token URL is called with Basic auth and the
 *   key header, and every request carries Authorization: Bearer <token> plus the
 *   key header. A 401 drops the token and the request is retried once.
 *
 * LM_API_URL is the REST base (".../santaba/rest") and LM_PORTAL_URL the portal
 * used for links in results.
 */

export interface GatewayConfig {
  apiUrl: string;
  portalUrl: string;
  authHeader?: { name: string; value: string };
  token?: { url: string; username: string; password: string };
}

/** Reads the gateway settings; undefined when LM_API_URL is not set. */
export function gatewayFromEnv(env: NodeJS.ProcessEnv = process.env): GatewayConfig | undefined {
  const apiUrl = (env.LM_API_URL || '').trim().replace(/\/+$/, '');
  if (!apiUrl) return undefined;
  const cfg: GatewayConfig = { apiUrl, portalUrl: (env.LM_PORTAL_URL || '').trim().replace(/\/+$/, '') };
  const raw = env.LM_AUTH_HEADER || '';
  const i = raw.indexOf(':');
  if (i > 0) {
    cfg.authHeader = { name: raw.slice(0, i).trim(), value: raw.slice(i + 1).trim() };
  }
  const url = (env.LM_GATEWAY_TOKEN_URL || '').trim();
  if (url) {
    cfg.token = { url, username: env.LM_GATEWAY_USERNAME || '', password: env.LM_GATEWAY_PASSWORD || '' };
  }
  return cfg;
}

const REFRESH_SKEW_MS = 5 * 60_000;
const DEFAULT_TTL_MS = 55 * 60_000;
const FAIL_BACKOFF_MS = 60_000;

/** Fetches and caches the gateway's token; one sign-in at a time. */
export class GatewayTokenSource {
  private token = '';
  private expiresAt = 0;
  // Set when token was fetched because the one before it was rejected.
  private replacement = false;
  private useGet = false;
  private inflight?: Promise<string>;
  private failedAt = 0;
  private failErr?: Error;

  constructor(
    private readonly cfg: GatewayConfig,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly now: () => number = Date.now,
  ) {}

  async get(): Promise<string> {
    const now = this.now();
    if (this.token && now + REFRESH_SKEW_MS < this.expiresAt) return this.token;
    return this.fetch(false);
  }

  /**
   * Reports that the gateway answered tok with 401 and returns the token to
   * retry with, or undefined for none. A token that was itself fetched to
   * replace a rejected one is not replaced again before it expires: a second
   * 401 in a row says the token is not the problem, and signing in on every
   * request would spend the token API's rate limit.
   */
  async rejected(tok: string): Promise<string | undefined> {
    if (this.token !== tok) return this.get();
    if (this.replacement) return undefined;
    this.token = '';
    return this.fetch(true);
  }

  private fetch(replacement: boolean): Promise<string> {
    if (!this.inflight) {
      if (this.failErr && this.now() - this.failedAt < FAIL_BACKOFF_MS) return Promise.reject(this.failErr);
      this.inflight = this.fetchToken(replacement).finally(() => {
        this.inflight = undefined;
      });
    }
    return this.inflight;
  }

  private async fetchToken(replacement: boolean): Promise<string> {
    const now = this.now();
    try {
      let res = await this.call(this.useGet ? 'GET' : 'POST');
      // A GET-only token API answers POST with 405, or 404/400 by policy.
      if (!this.useGet && [400, 404, 405].includes(res.status)) {
        const get = await this.call('GET');
        if (get.ok) this.useGet = true;
        res = get;
      }
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`gateway token call ${this.cfg.token!.url} returned HTTP ${res.status}: ${snippet(text)}${hint(res.status, this.cfg)}`);
      }
      const { token, expiresAt } = parseToken(text, now);
      this.token = token;
      this.expiresAt = expiresAt;
      this.replacement = replacement;
      this.failErr = undefined;
      return token;
    } catch (e) {
      this.failErr = e instanceof Error ? e : new Error(String(e));
      this.failedAt = now;
      throw this.failErr;
    }
  }

  private call(method: 'GET' | 'POST'): Promise<Response> {
    const t = this.cfg.token!;
    const headers: Record<string, string> = {
      Authorization: 'Basic ' + Buffer.from(`${t.username}:${t.password}`).toString('base64'),
      Accept: 'application/json',
    };
    if (this.cfg.authHeader) headers[this.cfg.authHeader.name] = this.cfg.authHeader.value;
    if (method === 'POST') headers['Content-Type'] = 'application/json';
    return this.fetchFn(t.url, { method, headers, body: method === 'POST' ? '{}' : undefined });
  }
}

function hint(status: number, cfg: GatewayConfig): string {
  if (status === 401) {
    return cfg.authHeader
      ? ` (check the gateway username, password and the ${cfg.authHeader.name} key)`
      : ' (check the gateway username and password)';
  }
  if (status === 403) return ' (the key may not be subscribed to the token API, or the source IP is not allow-listed)';
  return '';
}

function snippet(s: string): string {
  s = s.trim();
  if (!s) return '(empty body)';
  return s.length > 512 ? s.slice(0, 512) + '…' : s;
}

/**
 * Reads {"access_token", "expires" | "expires_in"} as IBM API Connect returns it:
 * expires as an epoch in seconds or milliseconds (or a small number of seconds),
 * expires_in as seconds. A missing, too-short or more-than-a-day expiry is taken
 * as 55 minutes.
 */
export function parseToken(text: string, now: number): { token: string; expiresAt: number } {
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error(`gateway token call: 2xx response is not JSON (check the token URL): ${snippet(text)}`);
  }
  const token = typeof raw.access_token === 'string' ? raw.access_token : '';
  if (!token) {
    throw new Error(`gateway token call: 2xx response has no access_token (keys: ${Object.keys(raw).join(', ')})`);
  }
  const num = (v: unknown) => (typeof v === 'number' ? v : typeof v === 'string' ? Number(v.trim()) : NaN);
  let exp = 0;
  const e = num(raw.expires);
  const ein = num(raw.expires_in);
  if (e > 0) {
    exp = e > 1e12 ? e : e > 1e9 ? e * 1000 : now + e * 1000;
  } else if (ein > 0) {
    exp = now + ein * 1000;
  }
  if (!(exp > now + REFRESH_SKEW_MS) || exp > now + 24 * 3600_000) exp = now + DEFAULT_TTL_MS;
  return { token, expiresAt: exp };
}
