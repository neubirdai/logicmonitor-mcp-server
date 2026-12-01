/**
 * Tests for LogicMonitor behind an API gateway
 */

import { describe, it, expect, afterEach, jest } from '@jest/globals';
import { gatewayFromEnv, GatewayTokenSource, parseToken } from './gateway.js';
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

  it('holds a failed sign-in for a minute', async () => {
    let now = 0;
    const { fn, calls } = fakeFetch(() => ({ status: 401, body: '{"error":"bad"}' }));
    const src = new GatewayTokenSource(cfg, fn, () => now);
    await expect(src.get()).rejects.toThrow(/HTTP 401.*username, password/);
    await expect(src.get()).rejects.toThrow(/HTTP 401/);
    expect(calls).toHaveLength(1);
    now = 61_000;
    await expect(src.get()).rejects.toThrow();
    expect(calls).toHaveLength(2);
  });
});

describe('LogicMonitorClient behind a gateway', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
    jest.restoreAllMocks();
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
