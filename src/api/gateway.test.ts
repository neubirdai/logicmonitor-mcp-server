/**
 * Tests for LogicMonitor behind an API gateway
 */

import { describe, it, expect, afterEach, jest } from '@jest/globals';
import {
  failBackoffMs,
  gatewayFromEnv,
  GatewayTokenSource,
  parseToken,
  resetSharedGatewayTokenSources,
  sharedGatewayTokenSource,
} from './gateway.js';
import { LogicMonitorClient } from './client.js';

type Call = { url: string; method: string; headers: Record<string, string> };

function fakeFetch(handler: (c: Call) => { status: number; body: unknown }) {
  const calls: Call[] = [];
  const fn = (async (input: any, init: any = {}) => {
    const c: Call = { url: String(input), method: init.method || 'GET', headers: { ...(init.headers || {}) } };
    calls.push(c);
    const { status, body } = handler(c);
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  }) as unknown as typeof fetch;
  return { fn, calls };
}

const KEY = 'Ocp-Apim-Subscription-Key';
const basicUP = 'Basic ' + Buffer.from('u:p').toString('base64');

describe('gatewayFromEnv', () => {
  it('is undefined without LM_API_URL', () => {
    expect(gatewayFromEnv({})).toBeUndefined();
  });

  it('reads the key header, portal and token sign-in', () => {
    const g = gatewayFromEnv({
      LM_API_URL: 'https://apim.example.com/lm/santaba/rest/',
      LM_AUTH_HEADER: `${KEY}: k`,
      LM_PORTAL_URL: 'https://acme.logicmonitor.com',
      LM_GATEWAY_TOKEN_URL: 'https://apim.example.com/token',
      LM_GATEWAY_USERNAME: 'u',
      LM_GATEWAY_PASSWORD: 'p',
    });
    expect(g).toEqual({
      apiUrl: 'https://apim.example.com/lm/santaba/rest',
      portalUrl: 'https://acme.logicmonitor.com',
      authHeader: { name: KEY, value: 'k' },
      token: { url: 'https://apim.example.com/token', username: 'u', password: 'p' },
    });
  });
});

describe('API Connect token call', () => {
  const cfg = gatewayFromEnv({
    LM_API_URL: 'https://apim/lm/santaba/rest',
    LM_AUTH_HEADER: `${KEY}: k`,
    LM_GATEWAY_TOKEN_URL: 'https://apim/token',
    LM_GATEWAY_USERNAME: 'u',
    LM_GATEWAY_PASSWORD: 'p',
  })!;
  type Seen = { url: string; method: string; body: unknown; headers: Record<string, string>; redirect: unknown };
  const TOKEN = '{"access_token":"t","expires_in":3600}';

  function source(route: (url: string, method: string) => Response) {
    const seen: Seen[] = [];
    const fn = (async (input: any, init: any = {}) => {
      const url = String(input);
      seen.push({ url, method: init.method, body: init.body, headers: { ...(init.headers || {}) }, redirect: init.redirect });
      return route(url, init.method);
    }) as unknown as typeof fetch;
    return { src: new GatewayTokenSource(cfg, fn), seen };
  }
  const to = (status: number, location?: string) =>
    new Response(null, { status, headers: location === undefined ? {} : { location } });

  it('sends Basic auth and the key header, following redirects by hand', async () => {
    const { src, seen } = source(() => new Response(TOKEN));
    expect(await src.get()).toBe('t');
    expect(seen).toHaveLength(1);
    expect(seen[0].headers.Authorization).toBe(basicUP);
    expect(seen[0].headers[KEY]).toBe('k');
    expect(seen[0].redirect).toBe('manual');
  });

  it('follows a 301 on the same origin, continuing a POST as a GET without a body', async () => {
    const { src, seen } = source((url) => (url === 'https://apim/token' ? to(301, '/token/') : new Response(TOKEN)));
    expect(await src.get()).toBe('t');
    expect(seen.map((c) => [c.url, c.method, c.body, c.headers['Content-Type']])).toEqual([
      ['https://apim/token', 'POST', '{}', 'application/json'],
      ['https://apim/token/', 'GET', undefined, undefined],
    ]);
    expect(seen[1].headers.Authorization).toBe(basicUP);
    expect(seen[1].headers[KEY]).toBe('k');
  });

  it('continues a 303 as a GET, and keeps the POST and its body on a 307', async () => {
    for (const [status, method, body] of [[303, 'GET', undefined], [307, 'POST', '{}']] as const) {
      const { src, seen } = source((url) => (url === 'https://apim/token' ? to(status, 'https://apim/v2/token') : new Response(TOKEN)));
      expect(await src.get()).toBe('t');
      expect([seen[1].url, seen[1].method, seen[1].body]).toEqual(['https://apim/v2/token', method, body]);
    }
  });

  it('refuses a redirect to another origin without calling it', async () => {
    for (const location of ['https://evil.example/token', 'http://apim/token', 'https://apim:8443/token']) {
      const { src, seen } = source(() => to(302, location));
      await expect(src.get()).rejects.toThrow(/gateway token call https:\/\/apim\/token answered HTTP 302 pointing to .*; not followed/);
      expect(seen).toHaveLength(1);
    }
  });

  it('stops after 5 redirects on the same origin', async () => {
    const { src, seen } = source(() => to(302, '/token'));
    await expect(src.get()).rejects.toThrow(/redirected more than 5 times; not followed/);
    expect(seen).toHaveLength(6);
  });

  it('reports a 3xx without a Location as the token call failing with that status', async () => {
    const { src, seen } = source(() => to(302));
    await expect(src.get()).rejects.toThrow(/returned HTTP 302/);
    expect(seen).toHaveLength(1);
  });

  it('refuses a redirect with an invalid Location', async () => {
    const { src, seen } = source(() => to(302, 'http://['));
    await expect(src.get()).rejects.toThrow(/answered HTTP 302 with an invalid Location; not followed/);
    expect(seen).toHaveLength(1);
  });
});

describe('Entra ID (LM_GATEWAY_SCOPE)', () => {
  const cfg = gatewayFromEnv({
    LM_API_URL: 'https://apim/lm/santaba/rest',
    LM_AUTH_HEADER: `${KEY}: k`,
    LM_GATEWAY_TOKEN_URL: 'https://login.example.com/t/oauth2/v2.0/token',
    LM_GATEWAY_USERNAME: 'app',
    LM_GATEWAY_PASSWORD: 's~e+c&r=t',
    LM_GATEWAY_SCOPE: 'api://x/.default',
  })!;

  it('posts the client-credentials form, without Basic auth or the gateway key', async () => {
    const inits: any[] = [];
    const fn = (async (_url: any, init: any) => {
      inits.push(init);
      return new Response('{"access_token":"jwt","expires_in":3599}');
    }) as unknown as typeof fetch;
    const src = new GatewayTokenSource(cfg, fn);
    expect(await src.get()).toBe('jwt');
    expect(await src.get()).toBe('jwt');
    expect(inits).toHaveLength(1);
    expect(inits[0].method).toBe('POST');
    expect(inits[0].redirect).toBe('error');
    expect(inits[0].headers).toEqual({ Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' });
    expect(Object.fromEntries(new URLSearchParams(inits[0].body))).toEqual({
      grant_type: 'client_credentials',
      client_id: 'app',
      client_secret: 's~e+c&r=t',
      scope: 'api://x/.default',
    });
  });

  it('does not retry a 400 with GET', async () => {
    const { fn, calls } = fakeFetch(() => ({ status: 400, body: { error: 'invalid_scope' } }));
    await expect(new GatewayTokenSource(cfg, fn).get()).rejects.toThrow(/HTTP 400.*invalid_scope.*scope\)/);
    expect(calls).toHaveLength(1);
  });
});

describe('parseToken', () => {
  const now = 1_800_000_000_000;
  it('reads expires as epoch seconds, ms or seconds, and expires_in', () => {
    expect(parseToken('{"access_token":"a","expires":1800003600}', now).expiresAt).toBe(1_800_003_600_000);
    expect(parseToken('{"access_token":"a","expires":1800003600000}', now).expiresAt).toBe(1_800_003_600_000);
    expect(parseToken('{"access_token":"a","expires":"3600"}', now).expiresAt).toBe(now + 3_600_000);
    expect(parseToken('{"access_token":"a","expires_in":1800}', now).expiresAt).toBe(now + 1_800_000);
    expect(parseToken('{"access_token":"a"}', now).expiresAt).toBe(now + 55 * 60_000);
  });
  it('names a missing token or a non-JSON body', () => {
    expect(() => parseToken('{"token":"a"}', now)).toThrow(/no access_token/);
    expect(() => parseToken('<html>', now)).toThrow(/not JSON/);
  });
});

describe('GatewayTokenSource', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  const cfg = {
    apiUrl: 'https://apim/lm/santaba/rest',
    portalUrl: '',
    authHeader: { name: KEY, value: 'k' },
    token: { url: 'https://apim/token', username: 'u', password: 'p' },
  };

  it('signs in with Basic auth and the key header, and caches the token', async () => {
    const { fn, calls } = fakeFetch(() => ({ status: 200, body: { access_token: 't1', expires_in: 3600 } }));
    const src = new GatewayTokenSource(cfg, fn);
    expect(await src.get()).toBe('t1');
    expect(await src.get()).toBe('t1');
    expect(calls).toHaveLength(1);
    expect(calls[0].method).toBe('POST');
    expect(calls[0].headers.Authorization).toBe(basicUP);
    expect(calls[0].headers[KEY]).toBe('k');
  });

  it('falls back to GET on 405 and remembers it', async () => {
    const { fn, calls } = fakeFetch((c) =>
      c.method === 'POST' ? { status: 405, body: '' } : { status: 200, body: { access_token: 't', expires_in: 3600 } });
    const src = new GatewayTokenSource(cfg, fn);
    expect(await src.get()).toBe('t');
    await src.rejected('t');
    expect(calls.map((c) => c.method)).toEqual(['POST', 'GET', 'GET']);
  });

  it('holds a refused sign-in for 5 minutes', async () => {
    let now = 0;
    const { fn, calls } = fakeFetch(() => ({ status: 401, body: '{"error":"bad"}' }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await expect(src.get()).rejects.toThrow(/HTTP 401.*username, password/);
    await expect(src.get()).rejects.toThrow(/HTTP 401/);
    expect(calls).toHaveLength(1);
    now = 5 * 60_000 + 1_000;
    await expect(src.get()).rejects.toThrow();
    expect(calls).toHaveLength(2);
  });

  it('keeps a wrong password within 5 token calls an hour', async () => {
    let now = 0;
    const { fn, calls } = fakeFetch(() => ({ status: 401, body: '' }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    for (let i = 0; i < 120; i++, now += 30_000) await src.get().catch(() => undefined);
    expect(calls.length).toBeLessThanOrEqual(5);
    expect([failBackoffMs(401, 1), failBackoffMs(401, 2), failBackoffMs(403, 3), failBackoffMs(401, 9), failBackoffMs(500, 1)])
      .toEqual([300_000, 600_000, 900_000, 900_000, 60_000]);
  });

  it('starts the hold when a slow sign-in fails', async () => {
    let now = 0;
    const fn = (async () => {
      now += 59_000; // fails just inside the fetch timeout
      return new Response('', { status: 500 });
    }) as unknown as typeof fetch;
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await expect(src.get()).rejects.toThrow();
    now += 30_000;
    const before = now;
    await expect(src.get()).rejects.toThrow();
    expect(now).toBe(before); // no second call
  });

  it('replaces a short-lived token half way through', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    let now = 0;
    let n = 0;
    const { fn } = fakeFetch(() => ({ status: 200, body: { access_token: `t${++n}`, expires_in: 300 } }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    expect(await src.get()).toBe('t1');
    now = 120_000;
    expect(await src.get()).toBe('t1');
    now = 180_000;
    expect(await src.get()).toBe('t2');
  });

  it('refuses a rejected replacement only within the hold', async () => {
    let now = 0;
    let n = 0;
    const { fn, calls } = fakeFetch(() => ({ status: 200, body: { access_token: `t${++n}`, expires_in: 3600 } }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    const t1 = await src.get();
    const t2 = (await src.rejected(t1))!;
    expect(await src.rejected(t2)).toBeUndefined();
    now = 15 * 60_000;
    expect(await src.rejected(t2)).toBeUndefined();
    now = 30 * 60_000 + 1_000;
    expect(await src.rejected(t2)).toBe('t3');
    expect(calls).toHaveLength(3);
  });

  it('retries soon after an outage, and waits on a rate-limited token API', () => {
    expect([1, 2, 3, 4, 9].map((n) => failBackoffMs(0, n))).toEqual([60_000, 120_000, 240_000, 300_000, 300_000]);
    expect(failBackoffMs(502, 9)).toBe(300_000);
    expect([failBackoffMs(429, 1), failBackoffMs(429, 3), failBackoffMs(403, 2)]).toEqual([300_000, 900_000, 600_000]);
  });

  it('says a held failure is held and for how long', async () => {
    let now = 0;
    const { fn } = fakeFetch(() => ({ status: 401, body: '' }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await expect(src.get()).rejects.toThrow(/HTTP 401/);
    now = 60_000;
    await expect(src.get()).rejects.toThrow(/HTTP 401.*not called again for 240s/);
  });

  it('backs off a GET refusal as a refused password, not a wrong method', async () => {
    let now = 0;
    const { fn, calls } = fakeFetch((c) => (c.method === 'POST' ? { status: 405, body: '' } : { status: 401, body: '' }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await expect(src.get()).rejects.toThrow();
    now = 2 * 60_000; // past a 1m hold, inside the 5m one
    await expect(src.get()).rejects.toThrow(/not called again/);
    expect(calls).toHaveLength(2);
  });

  it('flags a short-lived token once', async () => {
    const spy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    let n = 0;
    let now = 0;
    const { fn } = fakeFetch(() => ({ status: 200, body: { access_token: `t${++n}`, expires_in: 300 } }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await src.get();
    now = 200_000;
    await src.get();
    expect(spy.mock.calls.filter((c) => String(c[0]).includes('lasts'))).toHaveLength(1);
    spy.mockRestore();
  });

  it('shares one source per sign-in', () => {
    resetSharedGatewayTokenSources();
    expect(sharedGatewayTokenSource(cfg)).toBe(sharedGatewayTokenSource({ ...cfg }));
    expect(sharedGatewayTokenSource({ ...cfg, token: { ...cfg.token, password: 'x' } })).not.toBe(sharedGatewayTokenSource(cfg));
  });
});

describe('LogicMonitorClient behind a gateway', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
    jest.restoreAllMocks();
    resetSharedGatewayTokenSources();
  });

  it('continues a 303 on the gateway as a GET without a body', async () => {
    const calls: { url: string; method: string; body: unknown; ct?: string }[] = [];
    global.fetch = (async (input: any, init: any = {}) => {
      const u = String(input);
      calls.push({ url: u, method: init.method, body: init.body, ct: init.headers?.['Content-Type'] });
      if (calls.length === 1) return new Response('moved', { status: 303, headers: { location: '/lm/santaba/rest/done' } });
      return new Response('{}', { status: 200 });
    }) as unknown as typeof fetch;
    const client = new LogicMonitorClient({
      company: '',
      bearerToken: '',
      gateway: { apiUrl: 'https://apim/lm/santaba/rest', portalUrl: '', authHeader: { name: KEY, value: 'k' } },
    });
    await (client as any).request('POST', '/x', { a: 1 });
    expect(calls.map((c) => [c.url, c.method, c.body === undefined, c.ct])).toEqual([
      ['https://apim/lm/santaba/rest/x', 'POST', false, 'application/json'],
      ['https://apim/lm/santaba/rest/done', 'GET', true, undefined],
    ]);
  });

  it('follows a redirect on the gateway, and refuses one elsewhere', async () => {
    const calls: string[] = [];
    global.fetch = (async (input: any) => {
      const u = String(input);
      calls.push(u);
      if (u.endsWith('/device/devices/1')) return new Response('', { status: 307, headers: { location: '/lm/santaba/rest/moved/1' } });
      if (u.endsWith('/moved/1')) return new Response('', { status: 302, headers: { location: 'https://evil.example/x' } });
      return new Response('{}', { status: 200 });
    }) as unknown as typeof fetch;
    const client = new LogicMonitorClient({
      company: '',
      bearerToken: '',
      gateway: { apiUrl: 'https://apim/lm/santaba/rest', portalUrl: '', authHeader: { name: KEY, value: 'k' } },
    });
    await expect(client.getDevice(1)).rejects.toThrow(/not followed/);
    expect(calls).toEqual(['https://apim/lm/santaba/rest/device/devices/1', 'https://apim/lm/santaba/rest/moved/1']);
  });

  it('sends only the key header, to the gateway, with portal links', async () => {
    const { fn, calls } = fakeFetch(() => ({ status: 200, body: { id: 'LMA1', name: 'dev' } }));
    global.fetch = fn;
    const client = new LogicMonitorClient({
      company: '',
      bearerToken: '',
      gateway: { apiUrl: 'https://apim/lm/santaba/rest', portalUrl: 'https://acme.logicmonitor.com', authHeader: { name: KEY, value: 'k' } },
    });
    await client.getDevice(1);
    expect(calls[0].url).toBe('https://apim/lm/santaba/rest/device/devices/1');
    expect(calls[0].headers[KEY]).toBe('k');
    expect(calls[0].headers.Authorization).toBeUndefined();
    expect(calls[0].headers['X-Version']).toBe('3');
    expect((await client.generateAlertLink('LMA1')).url).toBe('https://acme.logicmonitor.com/santaba/uiv4/alerts/LMA1');
  });

  it('signs in at the token URL and retries a 401 once with a new token', async () => {
    let tokens = 0;
    let rejected = false;
    const { fn, calls } = fakeFetch((c) => {
      if (c.url === 'https://apim/token') {
        tokens++;
        return { status: 200, body: { access_token: `t${tokens}`, expires_in: 3600 } };
      }
      if (!rejected) {
        rejected = true;
        return { status: 401, body: { errorMessage: 'expired' } };
      }
      return { status: 200, body: { id: 1 } };
    });
    global.fetch = fn;
    const client = new LogicMonitorClient({
      company: '',
      bearerToken: '',
      gateway: {
        apiUrl: 'https://apim/lm/santaba/rest',
        portalUrl: '',
        authHeader: { name: KEY, value: 'k' },
        token: { url: 'https://apim/token', username: 'u', password: 'p' },
      },
    });
    await client.getDevice(1);
    const api = calls.filter((c) => c.url !== 'https://apim/token');
    expect(api.map((c) => c.headers.Authorization)).toEqual(['Bearer t1', 'Bearer t2']);
    expect(api.every((c) => c.headers[KEY] === 'k')).toBe(true);
  });

  it('does not sign in again when a replacement token is rejected too', async () => {
    let tokens = 0;
    const { fn, calls } = fakeFetch((c) => {
      if (c.url === 'https://apim/token') {
        tokens++;
        return { status: 200, body: { access_token: `t${tokens}`, expires_in: 3600 } };
      }
      return { status: 401, body: { errorMessage: 'not subscribed' } };
    });
    global.fetch = fn;
    const client = new LogicMonitorClient({
      company: '',
      bearerToken: '',
      gateway: {
        apiUrl: 'https://apim/lm/santaba/rest',
        portalUrl: '',
        token: { url: 'https://apim/token', username: 'u', password: 'p' },
      },
    });
    for (let i = 0; i < 4; i++) {
      await expect(client.getDevice(1)).rejects.toThrow(/401/);
    }
    expect(tokens).toBe(2);
    expect(calls.filter((c) => c.url !== 'https://apim/token')).toHaveLength(5);
  });

  it('is unchanged without a gateway', async () => {
    const { fn, calls } = fakeFetch(() => ({ status: 200, body: { id: 1 } }));
    global.fetch = fn;
    const client = new LogicMonitorClient({ company: 'acme', bearerToken: 'lm', gateway: undefined });
    await client.getDevice(1);
    expect(calls[0].url).toBe('https://acme.logicmonitor.com/santaba/rest/device/devices/1');
    expect(calls[0].headers.Authorization).toBe('Bearer lm');
  });
});
