/**
 * End-to-end tests for the per-IP HTTP request limits and MCP_DISABLE_RATE_LIMIT.
 *
 * The MCP endpoint allows one client IP 100 requests per 15 minutes. A client
 * that opens an MCP session per tool call sends four requests a call
 * (initialize, notifications/initialized, the call, DELETE), so it is refused
 * from its 26th call. MCP_DISABLE_RATE_LIMIT=true lifts that for a server only
 * trusted clients can reach.
 */

import { describe, it, expect, afterEach } from '@jest/globals';
import { spawn, ChildProcess } from 'child_process';
import http from 'http';
import { once } from 'events';
import { existsSync } from 'fs';
import { join } from 'path';

const buildPath = join(process.cwd(), 'build', 'servers', 'index.js');
if (!existsSync(buildPath)) {
  throw new Error('Build directory not found. Please run "npm run build" before running e2e tests.');
}

const MCP_REQUEST_LIMIT = 100;

async function startServer(env: Record<string, string>, port: number): Promise<ChildProcess> {
  const child = spawn('node', ['build/servers/index.js'], {
    env: {
      ...process.env,
      LM_COMPANY: 'example',
      LM_BEARER_TOKEN: 'not-a-real-token',
      MCP_TRANSPORT: 'streamable-http',
      MCP_ADDRESS: `localhost:${port}`,
      MCP_LOG_FORMAT: 'human',
      NODE_ENV: 'test',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`server did not start:\n${output.slice(-500)}`)), 15000);
    const onData = (data: Buffer) => {
      output += data.toString();
      if (output.includes(`running on http://localhost:${port}`)) {
        clearTimeout(timeout);
        resolve();
      }
    };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onData);
    child.on('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`server exited with code ${code}:\n${output.slice(-500)}`));
    });
  });
  return child;
}

async function stopServer(child: ChildProcess): Promise<void> {
  child.removeAllListeners('exit');
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const forceKill = setTimeout(() => child.kill('SIGKILL'), 2000);
  await exited;
  clearTimeout(forceKill);
}

function initialize(port: number): Promise<number> {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'rate-limit-test', version: '1' } },
  });
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: 'localhost',
        port,
        path: '/mcp',
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode || 0));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

async function statuses(port: number, requests: number): Promise<number[]> {
  const out: number[] = [];
  for (let i = 0; i < requests; i++) {
    out.push(await initialize(port));
  }
  return out;
}

describe('HTTP request limits', () => {
  let server: ChildProcess | undefined;

  afterEach(async () => {
    if (server) {
      await stopServer(server);
      server = undefined;
    }
  });

  it('refuses MCP requests past the per-IP limit by default', async () => {
    server = await startServer({}, 3951);

    const got = await statuses(3951, MCP_REQUEST_LIMIT + 1);

    expect(got.slice(0, MCP_REQUEST_LIMIT).every(status => status === 200)).toBe(true);
    expect(got[MCP_REQUEST_LIMIT]).toBe(429);
  }, 30000);

  it('refuses nothing with MCP_DISABLE_RATE_LIMIT=true', async () => {
    server = await startServer({ MCP_DISABLE_RATE_LIMIT: 'true' }, 3952);

    // Past the global limit of 500 as well as the MCP endpoint's 100.
    const got = await statuses(3952, 520);

    expect(got.filter(status => status !== 200)).toEqual([]);
  }, 60000);
});
