/**
 * End to end: the built server (dist/mcp/index.js) in AUTH_MODE=oauth against
 * a real AuthPlane, driven by the official MCP client over Streamable HTTP.
 *
 * Skips unless the live AuthPlane variables are set (see
 * tests/integration/auth/harness.ts) and `npm run build` has produced dist/.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import { existsSync, mkdtempSync, openSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  configured, ISSUER, ALL_SCOPES, LiveAuthplane, newDpopProvider, serverEnv, type ClientCredentials,
} from '../../integration/auth/harness';

const REPO = path.resolve(__dirname, '../../..');
const ENTRY = path.join(REPO, 'dist/mcp/index.js');
const built = existsSync(ENTRY);

const PORT = 3100;
const DPOP_PORT = 3101;
const BASE = `http://127.0.0.1:${PORT}`;
const RESOURCE = `http://localhost:${PORT}/mcp`;
const DPOP_BASE = `http://127.0.0.1:${DPOP_PORT}`;
const DPOP_RESOURCE = `http://localhost:${DPOP_PORT}/mcp`;
const INITIALIZE = {
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } },
};

async function startServer(env: Record<string, string>, logFile: string): Promise<ChildProcess> {
  const out = openSync(logFile, 'a');
  const child: ChildProcess = spawn(process.execPath, [ENTRY], {
    // Pinned environment: do not inherit .env or the developer's shell. The
    // cast is needed because types/test-env.d.ts makes NODE_ENV mandatory on
    // ProcessEnv, and the child deliberately runs without it.
    env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, ...env } as unknown as NodeJS.ProcessEnv,
    stdio: ['ignore', out, out],
    cwd: REPO,
  });
  const base = `http://127.0.0.1:${env.PORT}`;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) {
      throw new Error(`server exited with ${child.exitCode}:\n${readFileSync(logFile, 'utf-8').slice(-2000)}`);
    }
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return child;
    } catch {
      // not up yet
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`server did not become healthy:\n${readFileSync(logFile, 'utf-8').slice(-2000)}`);
}

function stop(child: ChildProcess | undefined): Promise<void> {
  return new Promise(resolve => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', () => resolve());
    child.kill();
    setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } resolve(); }, 5000);
  });
}

async function post(base: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body: JSON.stringify(body),
  });
}

/** `Response.json()` is `unknown`; these are assertions over untyped documents. */
async function getJson(url: string): Promise<any> {
  return (await fetch(url)).json();
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  return Promise.race([
    p,
    new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`${label} did not complete within ${ms}ms`)), ms)),
  ]);
}

describe.skipIf(!configured || !built)('e2e: AUTH_MODE=oauth server', () => {
  const as = new LiveAuthplane();
  let dir: string;
  let server: ChildProcess | undefined;
  let dpopServer: ChildProcess | undefined;
  let alice: ClientCredentials;
  let bob: ClientCredentials;
  let writer: ClientCredentials;
  let aliceToken: string;
  let bobToken: string;
  let writerToken: string;

  beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'n8n-mcp-e2e-'));
    await as.ensureResource('n8n-mcp-e2e', RESOURCE, ALL_SCOPES);
    await as.ensureResource('n8n-mcp-e2e-dpop', DPOP_RESOURCE, ALL_SCOPES);
    alice = await as.newClient('e2e-alice', 'n8n:docs n8n:workflows:read');
    bob = await as.newClient('e2e-bob', 'n8n:docs');
    writer = await as.newClient('e2e-writer', ALL_SCOPES.join(' '));
    // The resource here is this suite's server (:3100/mcp), not the harness
    // default — an audience for the wrong port is refused, correctly.
    aliceToken = await as.mint(alice, 'n8n:docs n8n:workflows:read', RESOURCE);
    bobToken = await as.mint(bob, 'n8n:docs', RESOURCE);
    writerToken = await as.mint(writer, ALL_SCOPES.join(' '), RESOURCE);

    server = await startServer(
      serverEnv({ PORT: String(PORT), HOST: '127.0.0.1', AUTHPLANE_RESOURCE: RESOURCE, MCP_AUTH_AUDIT_FILE: path.join(dir, 'audit.log') }),
      path.join(dir, 'server.log')
    );
  }, 120_000);

  afterAll(async () => {
    await stop(server);
    await stop(dpopServer);
    await as.cleanup();
    rmSync(dir, { recursive: true, force: true });
  });

  it('an unauthenticated client can discover the authorization server (RFC 9728 chain)', async () => {
    const res = await post(BASE, INITIALIZE);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' }, id: null });
    const challenge = res.headers.get('www-authenticate') ?? '';
    const prmUrl = /resource_metadata="([^"]+)"/.exec(challenge)?.[1];
    expect(prmUrl).toBe(`http://localhost:${PORT}/.well-known/oauth-protected-resource/mcp`);

    const prm = await getJson(prmUrl!.replace('localhost', '127.0.0.1'));
    expect(prm).toMatchObject({ resource: RESOURCE, authorization_servers: [ISSUER], scopes_supported: ALL_SCOPES });

    const asMeta = await getJson(`${prm.authorization_servers[0]}/.well-known/oauth-authorization-server`);
    expect(asMeta.token_endpoint).toBeTruthy();
    expect(asMeta.authorization_endpoint).toBeTruthy();
  });

  it('the root endpoint advertises OAuth and /health stays public', async () => {
    const info = await getJson(`${BASE}/`);
    expect(info.authentication).toMatchObject({ type: 'OAuth 2.1', resource: RESOURCE, authorization_servers: [ISSUER] });
    expect((await fetch(`${BASE}/health`)).status).toBe(200);
  });

  it('the official MCP client connects, lists tools and calls a docs tool with a read token', async () => {
    const client = new Client({ name: 'e2e', version: '1' });
    const transport = new StreamableHTTPClientTransport(new URL(`${BASE}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${aliceToken}` } },
    });
    await withTimeout(client.connect(transport), 20_000, 'connect');
    try {
      const { tools } = await withTimeout(client.listTools(), 20_000, 'tools/list');
      expect(tools.map(t => t.name)).toContain('search_nodes');
      expect(tools.map(t => t.name)).toContain('n8n_create_workflow');

      const result: any = await withTimeout(
        client.callTool({ name: 'search_nodes', arguments: { query: 'slack', limit: 1 } }),
        30_000,
        'search_nodes'
      );
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toMatch(/slack/i);
    } finally {
      await transport.close();
    }
  });

  it('a denied tool call is a tool error that returns promptly, never a hang', async () => {
    const client = new Client({ name: 'e2e', version: '1' });
    const transport = new StreamableHTTPClientTransport(new URL(`${BASE}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${aliceToken}` } },
    });
    await withTimeout(client.connect(transport), 20_000, 'connect');
    try {
      const started = Date.now();
      const result: any = await withTimeout(
        client.callTool({ name: 'n8n_create_workflow', arguments: { name: 'x', nodes: [], connections: {} } }),
        10_000,
        'denied call'
      );
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(result.isError).toBe(true);
      const body = JSON.parse(result.content[0].text);
      expect(body).toMatchObject({ error: 'INSUFFICIENT_SCOPE', required_scope: 'n8n:workflows:write', tool: 'n8n_create_workflow' });
      expect(body.granted_scopes).toEqual(expect.arrayContaining(['n8n:docs', 'n8n:workflows:read']));

      // The session is still usable afterwards.
      const { tools } = await withTimeout(client.listTools(), 20_000, 'tools/list after denial');
      expect(tools.length).toBeGreaterThan(0);
    } finally {
      await transport.close();
    }
  });

  it('a write-scoped token passes the scope check on the same tool', async () => {
    const client = new Client({ name: 'e2e', version: '1' });
    const transport = new StreamableHTTPClientTransport(new URL(`${BASE}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${writerToken}` } },
    });
    await withTimeout(client.connect(transport), 20_000, 'connect');
    try {
      const result: any = await withTimeout(
        client.callTool({ name: 'n8n_create_workflow', arguments: { name: 'x', nodes: [], connections: {} } }),
        30_000,
        'create'
      );
      // No n8n is configured in this environment, so the tool itself fails —
      // what matters is that the failure is the tool's, not the scope check's.
      const text = result.content?.[0]?.text ?? '';
      expect(text).not.toContain('INSUFFICIENT_SCOPE');
    } finally {
      await transport.close();
    }
  });

  it('binds the session to the subject that opened it and accepts a refreshed token of the same subject', async () => {
    const init = await post(BASE, INITIALIZE, { Authorization: `Bearer ${aliceToken}` });
    expect(init.status).toBe(200);
    const sid = init.headers.get('mcp-session-id');
    expect(sid).toBeTruthy();
    const toolsList = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };

    const asBob = await post(BASE, toolsList, { Authorization: `Bearer ${bobToken}`, 'mcp-session-id': sid! });
    expect(asBob.status).toBe(401);
    expect(asBob.headers.get('www-authenticate')).toContain('error="invalid_token"');

    const refreshed = await as.mint(alice, 'n8n:docs', RESOURCE);
    expect(refreshed).not.toBe(aliceToken);
    const asAliceAgain = await post(BASE, toolsList, { Authorization: `Bearer ${refreshed}`, 'mcp-session-id': sid! });
    expect(asAliceAgain.status).toBe(200);

    const del = await fetch(`${BASE}/mcp`, { method: 'DELETE', headers: { Authorization: `Bearer ${refreshed}`, 'mcp-session-id': sid! } });
    expect(del.status).toBe(204);
  });

  it('the audit file attributes events to subjects and never contains a token', async () => {
    await new Promise(r => setTimeout(r, 300));
    const lines = readFileSync(path.join(dir, 'audit.log'), 'utf-8').trim().split('\n').map(l => JSON.parse(l));
    const events = new Set(lines.map(l => l.event));
    expect(events).toContain('auth_failed');
    expect(events).toContain('authenticated');
    expect(events).toContain('session_bound');
    expect(events).toContain('session_mismatch');
    expect(events).toContain('tool_call_denied_scope');
    expect(events).toContain('tool_call_authorized');
    const denied = lines.find(l => l.event === 'tool_call_denied_scope');
    expect(denied).toMatchObject({ tool: 'n8n_create_workflow', required: 'n8n:workflows:write', sub: alice.clientId });
    const raw = readFileSync(path.join(dir, 'audit.log'), 'utf-8');
    for (const token of [aliceToken, bobToken, writerToken]) {
      expect(raw).not.toContain(token);
    }
  });

  it('MCP_AUTH_DPOP=required over the wire: bearer refused with a DPoP challenge, DPoP-bound token accepted', async () => {
    dpopServer = await startServer(
      serverEnv({ PORT: String(DPOP_PORT), HOST: '127.0.0.1', AUTHPLANE_RESOURCE: DPOP_RESOURCE, MCP_AUTH_DPOP: 'required' }),
      path.join(dir, 'server-dpop.log')
    );

    const bearerOnly = await post(DPOP_BASE, INITIALIZE, { Authorization: `Bearer ${aliceToken}` });
    expect(bearerOnly.status).toBe(401);
    expect(bearerOnly.headers.get('www-authenticate')).toMatch(/^DPoP realm="n8n-mcp"/);
    expect(bearerOnly.headers.get('www-authenticate')).toContain('algs="ES256 RS256"');

    const prm = await getJson(`${DPOP_BASE}/.well-known/oauth-protected-resource/mcp`);
    expect(prm.dpop_bound_access_tokens_required).toBe(true);

    const dpop = await newDpopProvider();
    const bound = await as.mint(alice, 'n8n:docs', DPOP_RESOURCE, dpop);
    const proof = (await dpop.buildHeadersAsync('POST', DPOP_RESOURCE, { accessToken: bound })).DPoP;
    const ok = await post(DPOP_BASE, INITIALIZE, { Authorization: `DPoP ${bound}`, DPoP: proof });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('mcp-session-id')).toBeTruthy();
  }, 60_000);
});
