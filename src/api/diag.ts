/**
 * Gateway call diagnostics, on when LM_DEBUG_GATEWAY=1.
 *
 * One JSON line per LogicMonitor call made through an API gateway, carrying
 * what a 401 investigation needs and the normal logs do not show: the
 * response headers (the gateway's request id, region and trace location;
 * secret-bearing header values are replaced by their length), which TCP
 * connection carried the call (so a bad gateway node shows as a bad socket),
 * and the gateway token's age and lifetime (so an expiring token shows as a
 * failure at a token age). The token itself is never written: only a
 * fingerprint and its JWT times.
 *
 * These lines bypass the server's log sanitizer on purpose: it would redact
 * keys such as "token" and "authorization" that here hold no secret.
 */
import { createHash } from 'node:crypto';
import diagnostics_channel from 'node:diagnostics_channel';

export const DEBUG_ENV = 'LM_DEBUG_GATEWAY';
export const TRACE_HEADER = 'x-nb-trace';

export function debugEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = (env[DEBUG_ENV] || '').trim().toLowerCase();
  return v === '1' || v === 'true';
}

export function debugLog(message: string, data: Record<string, unknown>): void {
  if (!debugEnabled()) return;
  console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'INFO', message, data }));
}

/** A short, stable identifier for a secret: the first 12 hex digits of its SHA-256. */
export function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 12);
}

/** The iat/nbf/exp claims of a JWT, in epoch seconds; undefined for a non-JWT token. */
export function jwtTimes(token: string): { iat?: number; nbf?: number; exp?: number } | undefined {
  const parts = token.split('.');
  if (parts.length !== 3) return undefined;
  try {
    const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    const num = (v: unknown) => (typeof v === 'number' ? v : undefined);
    return { iat: num(payload.iat), nbf: num(payload.nbf), exp: num(payload.exp) };
  } catch {
    return undefined;
  }
}

// Header values that carry a credential or a session are replaced by their length.
const SECRET_HEADERS = /^(set-cookie|cookie|authorization|proxy-authorization|ocp-apim-subscription-key|x-ibm-client-id|x-ibm-client-secret|apikey|x-api-key)$/i;

/** Every response header, with secret-bearing values replaced by "<N chars>". */
export function headerSummary(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, name) => {
    out[name.toLowerCase()] = SECRET_HEADERS.test(name) ? `<${value.length} chars>` : value;
  });
  return out;
}

/** Which TCP connection carried a request, from undici's diagnostics channel. */
export interface ConnInfo {
  /** A small per-process number for the socket; the same number means the same connection was reused. */
  socket: number;
  remote: string;
  localPort?: number;
  /** How many requests this socket has carried so far, this one included. */
  sends: number;
}

let socketSeq = 0;
const socketIds = new WeakMap<object, { id: number; sends: number }>();
const byTrace = new Map<string, ConnInfo>();
let subscribed = false;

/**
 * Starts recording, per x-nb-trace request header, the socket undici sends
 * the request on. Node's fetch is undici; its 'undici:client:sendHeaders'
 * event carries the raw header block and the socket.
 */
export function subscribeConnections(): void {
  if (subscribed) return;
  subscribed = true;
  diagnostics_channel.subscribe('undici:client:sendHeaders', (msg: unknown) => {
    try {
      const { request, headers, socket } = msg as { request?: { headers?: unknown }; headers?: unknown; socket?: any };
      const raw =
        typeof headers === 'string'
          ? headers
          : Array.isArray(headers)
            ? headers.join('\r\n')
            : Array.isArray(request?.headers)
              ? (request!.headers as unknown[]).join('\r\n')
              : String(request?.headers ?? '');
      const m = new RegExp(`${TRACE_HEADER}:\\s*([A-Za-z0-9-]+)`, 'i').exec(raw);
      if (!m || !socket) return;
      let entry = socketIds.get(socket);
      if (!entry) {
        entry = { id: ++socketSeq, sends: 0 };
        socketIds.set(socket, entry);
      }
      entry.sends++;
      byTrace.set(m[1], {
        socket: entry.id,
        remote: `${socket.remoteAddress ?? '?'}:${socket.remotePort ?? '?'}`,
        localPort: socket.localPort,
        sends: entry.sends,
      });
    } catch {
      // diagnostics only; never fail a request over them
    }
  });
}

export function newTrace(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

/** The connection recorded for a trace id, and forgets it. */
export function takeConn(trace: string): ConnInfo | undefined {
  const c = byTrace.get(trace);
  byTrace.delete(trace);
  return c;
}
