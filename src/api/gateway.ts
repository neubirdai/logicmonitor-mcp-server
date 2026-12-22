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
 *   key header. A 401 drops the token and the request is retried once;
 * - with LM_GATEWAY_SCOPE too, the token URL is an OAuth 2.0 one (Microsoft Entra
 *   ID): a client-credentials form POST, the username and password being the
 *   client id and secret. The key header is not sent on that call: it goes to the
 *   identity provider, not the gateway.
 *
 * LM_API_URL is the REST base (".../santaba/rest") and LM_PORTAL_URL the portal
 * used for links in results.
 */

import { debugLog, fingerprint, jwtTimes } from './diag.js';

export interface GatewayConfig {
  apiUrl: string;
  portalUrl: string;
  authHeader?: { name: string; value: string };
  token?: { url: string; username: string; password: string; scope?: string };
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
    const scope = (env.LM_GATEWAY_SCOPE || '').trim();
    if (scope) cfg.token.scope = scope;
  }
  return cfg;
}

// A token is replaced REFRESH_SKEW_MS before it expires, or half way through
// one that lasts less than twice that.
const REFRESH_SKEW_MS = 5 * 60_000;
const DEFAULT_TTL_MS = 55 * 60_000;
// A failed sign-in is held, doubling with each failure in a row. A refused
// username, password or key (401/403), or the token API's own rate limit
// (429), starts at 5m and stops at 15m: a wrong password costs at most 5 token
// calls in its first hour and 4 an hour after. Anything else (network,
// timeout, 5xx) starts at 1m and stops at 5m, so a sign-in is retried soon
// after an outage ends.
const FAIL_BACKOFF_MS = 60_000;
const FAIL_BACKOFF_MAX_MS = 5 * 60_000;
const AUTH_FAIL_BACKOFF_MS = 5 * 60_000;
const AUTH_FAIL_BACKOFF_MAX_MS = 15 * 60_000;
// A token fetched to replace a rejected one is not replaced again for this
// long: 30m keeps a key refused on some paths to about two extra calls an hour.
const REPLACEMENT_HOLD_MS = 30 * 60_000;
// A token lasting less than this costs more calls an hour (one per half
// lifetime) than a 5-an-hour token API allows.
const SHORT_TOKEN_WARN_MS = 12 * 60_000;

/** How long the n-th failed sign-in in a row is held. */
export function failBackoffMs(status: number, n: number): number {
  const auth = status === 401 || status === 403 || status === 429;
  let d = auth ? AUTH_FAIL_BACKOFF_MS : FAIL_BACKOFF_MS;
  const top = auth ? AUTH_FAIL_BACKOFF_MAX_MS : FAIL_BACKOFF_MAX_MS;
  for (let i = 1; i < n && d < top; i++) d *= 2;
  return Math.min(d, top);
}

/** When a token expiring at exp is replaced (at least 10s from now). */
export function refreshAt(now: number, exp: number): number {
  const life = exp - now;
  return now + Math.max(life - Math.min(REFRESH_SKEW_MS, life / 2), 10_000);
}

class GatewayTokenError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

const shared = new Map<string, GatewayTokenSource>();

/**
 * The one token source for this sign-in, so every client in the server shares
 * its token, backoff and rate-limit care instead of each signing in.
 */
export function sharedGatewayTokenSource(cfg: GatewayConfig): GatewayTokenSource {
  const key = JSON.stringify([cfg.token, cfg.authHeader]);
  let src = shared.get(key);
  if (!src) {
    src = new GatewayTokenSource(cfg);
    shared.set(key, src);
  }
  return src;
}

/** Forgets the shared sources (tests). */
export function resetSharedGatewayTokenSources(): void {
  shared.clear();
}

/** Fetches and caches the gateway's token; one sign-in at a time. */
export class GatewayTokenSource {
  private token = '';
  private refreshAt = 0;
  // When token was fetched because the one before it was rejected.
  private replacedAt?: number;
  private useGet = false;
  private inflight?: Promise<string>;
  private failedAt = 0;
  private failErr?: Error;
  private failWait = 0;
  private fails = 0;
  private shortWarned = false;
  // Diagnostics (LM_DEBUG_GATEWAY): when the token was fetched, when it
  // expires, and how many have been fetched by this source.
  private fetchedAt = 0;
  private expiresAt = 0;
  private fetchCount = 0;

  constructor(
    private readonly cfg: GatewayConfig,
    private readonly fetchFn: typeof fetch = fetch,
    private readonly now: () => number = Date.now,
  ) {}

  /**
   * What the diagnostics log about the token tok on each call: a fingerprint,
   * its age and time to expiry, how many tokens this source has fetched, and
   * whether tok replaced a rejected one. Never the token.
   */
  describe(tok: string): Record<string, unknown> {
    const now = this.now();
    const current = tok === this.token;
    const jwt = jwtTimes(tok);
    return {
      fp: fingerprint(tok),
      current,
      age_s: current && this.fetchedAt ? Math.round((now - this.fetchedAt) / 1000) : undefined,
      expires_in_s: current && this.expiresAt ? Math.round((this.expiresAt - now) / 1000) : undefined,
      refresh_in_s: current && this.refreshAt ? Math.round((this.refreshAt - now) / 1000) : undefined,
      replacement: current && this.replacedAt !== undefined,
      fetch_count: this.fetchCount,
      jwt_exp_in_s: jwt?.exp ? Math.round(jwt.exp - now / 1000) : undefined,
      jwt_iat_age_s: jwt?.iat ? Math.round(now / 1000 - jwt.iat) : undefined,
    };
  }

  async get(): Promise<string> {
    const now = this.now();
    if (this.token && now < this.refreshAt) return this.token;
    return this.fetch(false);
  }

  /**
   * Reports that the gateway answered tok with 401 and returns the token to
   * retry with, or undefined for none. A token fetched to replace a rejected
   * one less than REPLACEMENT_HOLD_MS ago is not replaced again: a 401 that
   * soon says the token is not the problem, and signing in on every request
   * would spend the token API's rate limit. After that, a 401 (tokens that end
   * sooner than they say, or a revoked token) gets a new token as usual.
   */
  async rejected(tok: string): Promise<string | undefined> {
    const held = this.replacedAt !== undefined && this.now() - this.replacedAt < REPLACEMENT_HOLD_MS;
    debugLog('gateway token rejected by the gateway', {
      ...this.describe(tok),
      already_replaced: this.token !== tok,
      replacement_hold: this.token === tok && held,
    });
    if (this.token !== tok) return this.get();
    if (held) return undefined;
    this.token = '';
    return this.fetch(true);
  }

  private fetch(replacement: boolean): Promise<string> {
    if (!this.inflight) {
      const now = this.now();
      if (this.failErr && now - this.failedAt < this.failWait) {
        const wait = Math.round((this.failedAt + this.failWait - now) / 1000);
        return Promise.reject(
          new Error(`${this.failErr.message} (the gateway token API is not called again for ${wait}s, to stay within its rate limit)`),
        );
      }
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
      // A GET-only token API answers POST with 405, or 404/400 by policy. The
      // GET's answer is the one that counts (a 401 there is a refused password).
      // An OAuth token endpoint (scope) only takes POST; its 400 is the answer.
      if (!this.useGet && !this.cfg.token!.scope && [400, 404, 405].includes(res.status)) {
        await res.body?.cancel();
        const get = await this.call('GET');
        if (get.ok) this.useGet = true;
        res = get;
      }
      const text = await res.text();
      if (!res.ok) {
        throw new GatewayTokenError(
          `gateway token call ${this.cfg.token!.url} returned HTTP ${res.status}: ${snippet(text)}${hint(res.status, this.cfg)}`,
          res.status,
        );
      }
      const { token, expiresAt } = parseToken(text, now);
      const done = this.now();
      if (expiresAt - done < SHORT_TOKEN_WARN_MS && !this.shortWarned) {
        this.shortWarned = true;
        console.error(
          `[LogicMonitor MCP] gateway token from ${this.cfg.token!.url} lasts ${Math.round((expiresAt - done) / 1000)}s; ` +
            'refreshing at half that costs more token calls than a 5-an-hour token API allows',
        );
      }
      this.token = token;
      this.refreshAt = refreshAt(done, expiresAt);
      this.replacedAt = replacement ? done : undefined;
      this.failErr = undefined;
      this.fails = 0;
      this.fetchedAt = done;
      this.expiresAt = expiresAt;
      this.fetchCount++;
      debugLog('gateway token fetched', {
        fp: fingerprint(token),
        lifetime_s: Math.round((expiresAt - done) / 1000),
        refresh_in_s: Math.round((this.refreshAt - done) / 1000),
        took_ms: done - now,
        replacement,
        fetch_count: this.fetchCount,
        jwt: jwtTimes(token),
      });
      return token;
    } catch (e) {
      // The hold runs from the failure: a slow token API can take long to fail.
      this.failErr = e instanceof Error ? e : new Error(String(e));
      this.fails++;
      this.failedAt = this.now();
      this.failWait = failBackoffMs(e instanceof GatewayTokenError ? e.status : 0, this.fails);
      debugLog('gateway token fetch failed', {
        status: e instanceof GatewayTokenError ? e.status : undefined,
        error: this.failErr.message.slice(0, 300),
        fails: this.fails,
        hold_s: Math.round(this.failWait / 1000),
        replacement,
      });
      throw this.failErr;
    }
  }

  private async call(method: 'GET' | 'POST'): Promise<Response> {
    const t = this.cfg.token!;
    if (t.scope) {
      return this.fetchFn(t.url, {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: t.username,
          client_secret: t.password,
          scope: t.scope,
        }).toString(),
        // A redirect would carry the secret elsewhere.
        redirect: 'error',
      });
    }
    const headers: Record<string, string> = {
      Authorization: 'Basic ' + Buffer.from(`${t.username}:${t.password}`).toString('base64'),
      Accept: 'application/json',
    };
    if (this.cfg.authHeader) headers[this.cfg.authHeader.name] = this.cfg.authHeader.value;
    if (method === 'POST') headers['Content-Type'] = 'application/json';
    // fetch drops only Authorization on a cross-origin redirect, not the key header, so
    // redirects are followed here, and only on the token URL's own origin.
    const init: RequestInit = { method, headers, body: method === 'POST' ? '{}' : undefined, redirect: 'manual' };
    const url = new URL(t.url);
    const res = await this.fetchFn(url.toString(), init);
    return followSameOriginRedirects(this.fetchFn, url, res, init, url.origin, `gateway token call ${t.url}`);
  }
}

/** The most redirects followed for one request. */
const MAX_REDIRECTS = 5;

/**
 * Follows the redirects of a request sent with redirect: 'manual', only while they stay
 * on origin, so the gateway key and credentials go nowhere else. As fetch does, a 303,
 * or a 301/302 after a POST, continues as a GET without a body. A 3xx without a
 * Location is returned as it is. what names the request in errors.
 */
export async function followSameOriginRedirects(
  fetchFn: typeof fetch,
  url: URL,
  response: Response,
  init: RequestInit,
  origin: string,
  what: string,
): Promise<Response> {
  for (let hops = 0; response.status >= 300 && response.status < 400; hops++) {
    const location = response.headers.get('location');
    if (!location) return response;
    await response.body?.cancel();
    let next: URL;
    try {
      next = new URL(location, url);
    } catch {
      throw new Error(`${what} answered HTTP ${response.status} with an invalid Location; not followed`);
    }
    if (next.origin !== origin) {
      throw new Error(
        `${what} answered HTTP ${response.status} pointing to ${next.origin}${next.pathname}; not followed (the gateway sign-in is only sent to ${origin})`,
      );
    }
    if (hops >= MAX_REDIRECTS) {
      throw new Error(`${what} was redirected more than ${MAX_REDIRECTS} times; not followed`);
    }
    if (response.status === 303 || ((response.status === 301 || response.status === 302) && init.method === 'POST')) {
      const headers = { ...(init.headers as Record<string, string>) };
      delete headers['Content-Type'];
      init = { ...init, method: 'GET', body: undefined, headers };
    }
    url = next;
    response = await fetchFn(url.toString(), init);
  }
  return response;
}

function hint(status: number, cfg: GatewayConfig): string {
  if (cfg.token?.scope) {
    if (status === 400) return ' (check the tenant ID, client ID and scope)';
    return status === 401 ? ' (check the client ID and client secret)' : '';
  }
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
 * expires_in as seconds. A short expiry is kept (the token is replaced half way
 * through); a missing, past or more-than-a-day one is taken as 55 minutes.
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
  if (!(exp > now) || exp > now + 24 * 3600_000) exp = now + DEFAULT_TTL_MS;
  return { token, expiresAt: exp };
}
