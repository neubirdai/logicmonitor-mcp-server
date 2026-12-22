import { describe, test, expect } from '@jest/globals';
import { debugEnabled, fingerprint, headerSummary, jwtTimes } from './diag.js';

describe('gateway diagnostics', () => {
  test('are off unless LM_DEBUG_GATEWAY is 1 or true', () => {
    expect(debugEnabled({})).toBe(false);
    expect(debugEnabled({ LM_DEBUG_GATEWAY: '0' })).toBe(false);
    expect(debugEnabled({ LM_DEBUG_GATEWAY: '1' })).toBe(true);
    expect(debugEnabled({ LM_DEBUG_GATEWAY: 'true' })).toBe(true);
  });

  test('a fingerprint is short, stable and not the secret', () => {
    const fp = fingerprint('super-secret-token-value');
    expect(fp).toHaveLength(12);
    expect(fp).toBe(fingerprint('super-secret-token-value'));
    expect('super-secret-token-value').not.toContain(fp);
  });

  test('reads the times of a JWT and nothing from an opaque token', () => {
    const payload = Buffer.from(JSON.stringify({ iat: 1700000000, nbf: 1700000000, exp: 1700003600, aud: 'x' })).toString('base64url');
    expect(jwtTimes(`eyJhbGciOiJSUzI1NiJ9.${payload}.sig`)).toEqual({ iat: 1700000000, nbf: 1700000000, exp: 1700003600 });
    expect(jwtTimes('opaque-token')).toBeUndefined();
  });

  test('header summary keeps gateway headers and hides credential values', () => {
    const h = new Headers({
      'x-ms-request-id': 'abc',
      'Ocp-Apim-Trace-Location': 'https://trace.example/x',
      'set-cookie': 'session=verysecret',
      Authorization: 'Bearer t',
    });
    expect(headerSummary(h)).toEqual({
      'x-ms-request-id': 'abc',
      'ocp-apim-trace-location': 'https://trace.example/x',
      'set-cookie': '<18 chars>',
      authorization: '<8 chars>',
    });
  });
});
