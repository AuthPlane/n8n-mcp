/**
 * AUTH_MODE=oauth in http-server-single-session.ts, with a fake TokenVerifier.
 *
 * Covers: the mode switch (B-series), the five gated routes and the public
 * ones (H/R-series), the 401 body and challenge, session binding (T-series),
 * CORS, multi-tenant interplay (I-series) and shutdown.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { SingleSessionHTTPServer } from '../../../src/http-server-single-session';
import type { TokenVerifier, VerifyRequest, VerifyResult } from '../../../src/auth/types';

vi.mock('../../../src/utils/logger', () => ({
  logger: { info: vi.fn(), error: vi.fn(), warn: vi.fn(), debug: vi.fn() }
}));
vi.mock('dotenv');
vi.mock('../../../src/mcp/server', () => ({
  N8NDocumentationMCPServer: class {
    connect = vi.fn().mockResolvedValue(undefined);
    close = vi.fn().mockResolvedValue(undefined);
  }
}));
vi.mock('../../../src/utils/console-manager', () => ({
  ConsoleManager: vi.fn(() => ({
    wrapOperation: vi.fn().mockImplementation(async (fn: () => Promise<any>) => fn())
  }))
}));
vi.mock('../../../src/utils/url-detector', () => ({
  getStartupBaseUrl: vi.fn(() => 'https://mcp.example.com'),
  formatEndpointUrls: vi.fn((baseUrl: string) => ({ health: `${baseUrl}/health`, mcp: `${baseUrl}/mcp`, root: baseUrl })),
  detectBaseUrl: vi.fn(() => 'https://mcp.example.com')
}));
vi.mock('../../../src/utils/version', () => ({ PROJECT_VERSION: '0.0.0-test' }));

// Streamable HTTP transport: records req.auth, fires onsessioninitialized on initialize.
// Classes rather than vi.fn().mockImplementation(): the vitest config restores
// mock implementations between tests, which would leave these as bare spies.
const transportCalls: Array<{ auth: any; body: any }> = [];
vi.mock('@modelcontextprotocol/sdk/server/streamableHttp.js', () => ({
  StreamableHTTPServerTransport: class {
    sessionId: string | undefined = undefined;
    onclose: (() => void) | null = null;
    onerror: ((e: Error) => void) | null = null;
    close = async () => undefined;
    constructor(private readonly options: any) {}
    async handleRequest(req: any, res: any, body?: any) {
      if (body && body.method === 'initialize') {
        const sid = this.options.sessionIdGenerator();
        this.sessionId = sid;
        this.options.onsessioninitialized?.(sid);
        res.setHeader('Mcp-Session-Id', sid);
      }
      transportCalls.push({ auth: req.auth, body });
      res.status(200).json({ jsonrpc: '2.0', result: {}, id: body?.id ?? 1 });
    }
  }
}));
vi.mock('@modelcontextprotocol/sdk/server/sse.js', () => {
  class MockSSEServerTransport {
    sessionId = 'sse-session-1';
    onclose: (() => void) | null = null;
    onerror: ((e: Error) => void) | null = null;
    close = vi.fn().mockResolvedValue(undefined);
    start = vi.fn().mockResolvedValue(undefined);
    handlePostMessage = vi.fn(async (req: any, res: any) => {
      transportCalls.push({ auth: req.auth, body: req.body });
      res.writeHead(202);
      res.end('Accepted');
    });
  }
  return { SSEServerTransport: MockSSEServerTransport };
});

// Express mock that captures routes and middleware.
const routes: { [method: string]: Array<{ path: string; handlers: any[] }> } = { get: [], post: [], delete: [] };
const middleware: any[] = [];
vi.mock('express', () => {
  const app = {
    get: vi.fn((path: string, ...handlers: any[]) => { routes.get.push({ path, handlers }); return app; }),
    post: vi.fn((path: string, ...handlers: any[]) => { routes.post.push({ path, handlers }); return app; }),
    delete: vi.fn((path: string, ...handlers: any[]) => { routes.delete.push({ path, handlers }); return app; }),
    use: vi.fn((handler: any) => { middleware.push(handler); return app; }),
    set: vi.fn(),
    listen: vi.fn((_port: number, _host: string, cb?: () => void) => {
      cb?.();
      return { on: vi.fn(), close: vi.fn((done: () => void) => done()) };
    })
  };
  const express: any = vi.fn(() => app);
  express.json = vi.fn(() => (req: any, _res: any, next: any) => { req.body = req.body || {}; next(); });
  return { default: express };
});

// The provider seam: a fake verifier instead of the AuthPlane SDK.
const PRM_PATH = '/.well-known/oauth-protected-resource/mcp';
const PRM_URL = `https://mcp.example.com${PRM_PATH}`;
const challenge = (reason: string) =>
  reason === 'no_auth_header'
    ? `Bearer realm="n8n-mcp", resource_metadata="${PRM_URL}"`
    : `Bearer realm="n8n-mcp", error="${reason === 'invalid_auth_format' ? 'invalid_request' : 'invalid_token'}", resource_metadata="${PRM_URL}"`;

// Token grammar for the fake: `good:<sub>:<scope scope>`; `down` simulates an unreachable AS.
const fakeVerifier: TokenVerifier & { verify: ReturnType<typeof vi.fn> } = {
  resource: 'https://mcp.example.com/mcp',
  protectedResourceMetadataPath: PRM_PATH,
  protectedResourceMetadataUrl: PRM_URL,
  protectedResourceMetadata: () => ({
    resource: 'https://mcp.example.com/mcp',
    authorization_servers: ['https://auth.example.com/'],
    scopes_supported: ['n8n:docs'],
  }),
  verify: vi.fn(async (req: VerifyRequest): Promise<VerifyResult> => {
    const header = req.authorization;
    if (!header) return { ok: false, status: 401, reason: 'no_auth_header', challenge: challenge('no_auth_header'), detail: 'none' };
    if (!/^Bearer /i.test(header)) return { ok: false, status: 401, reason: 'invalid_auth_format', challenge: challenge('invalid_auth_format'), detail: 'scheme' };
    const token = header.slice(7);
    if (token === 'down') return { ok: false, status: 503, reason: 'as_unavailable', challenge: challenge('invalid_token'), detail: 'JWKSFetchError' };
    const m = /^good:([^:]+):(.*)$/.exec(token);
    if (!m) return { ok: false, status: 401, reason: 'invalid_token', challenge: challenge('invalid_token'), detail: 'InvalidSignature' };
    return {
      ok: true,
      token,
      identity: { sub: m[1], clientId: 'client-1', scopes: m[2].split(' ').filter(Boolean), jti: `jti-${m[1]}`, issuer: 'https://auth.example.com/', expiresAt: 1_900_000_000, scheme: 'Bearer' },
    };
  }),
  close: vi.fn(async () => undefined),
};
const createAuthplaneVerifier = vi.fn(async () => fakeVerifier);
vi.mock('../../../src/auth/authplane', () => ({ createAuthplaneVerifier }));

const ALICE = 'Bearer good:alice:n8n:docs n8n:workflows:read';
const BOB = 'Bearer good:bob:n8n:docs';
const INITIALIZE = {
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } }
};
const TOOLS_LIST = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };
const UNAUTHORIZED_BODY = { jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' }, id: null };

function oauthEnv() {
  process.env.AUTH_MODE = 'oauth';
  process.env.AUTHPLANE_ISSUER = 'https://auth.example.com';
  process.env.BASE_URL = 'https://mcp.example.com';
  delete process.env.AUTH_TOKEN;
}

function handler(method: 'get' | 'post' | 'delete', path: string) {
  const route = routes[method].find(r => r.path === path);
  return route ? route.handlers[route.handlers.length - 1] : null;
}

function mockReqRes(init: { method?: string; path?: string; headers?: Record<string, string>; body?: any; query?: any } = {}) {
  const headers: Record<string, string> = {};
  const res: any = {
    status: vi.fn().mockReturnThis(),
    json: vi.fn().mockReturnThis(),
    send: vi.fn().mockReturnThis(),
    end: vi.fn(),
    writeHead: vi.fn(),
    sendStatus: vi.fn().mockReturnThis(),
    setHeader: vi.fn((k: string, v: string) => { headers[k.toLowerCase()] = v; }),
    getHeader: (k: string) => headers[k.toLowerCase()],
    on: vi.fn(),
    headersSent: false,
    locals: {},
    headers,
  };
  const req: any = {
    method: init.method ?? 'POST',
    path: init.path ?? '/mcp',
    url: init.path ?? '/mcp',
    originalUrl: init.path ?? '/mcp',
    headers: init.headers ?? {},
    body: init.body ?? {},
    query: init.query ?? {},
    ip: '127.0.0.1',
    get: vi.fn((h: string) => req.headers[h.toLowerCase()]),
  };
  return { req, res };
}

async function runMiddleware(req: any, res: any) {
  for (const mw of middleware) {
    let nexted = false;
    await mw(req, res, () => { nexted = true; });
    if (!nexted) return;
  }
}

describe('AUTH_MODE=oauth', () => {
  const originalEnv = process.env;
  let server: SingleSessionHTTPServer | null = null;
  let consoleSpies: Array<{ mockRestore: () => void }> = [];

  beforeEach(() => {
    process.env = { ...originalEnv };
    process.env.PORT = '0';
    routes.get = []; routes.post = []; routes.delete = [];
    middleware.length = 0;
    transportCalls.length = 0;
    vi.clearAllMocks();
    createAuthplaneVerifier.mockResolvedValue(fakeVerifier);
    consoleSpies = [
      vi.spyOn(console, 'log').mockImplementation(() => {}),
      vi.spyOn(console, 'warn').mockImplementation(() => {}),
      vi.spyOn(console, 'error').mockImplementation(() => {}),
    ];
  });

  afterEach(async () => {
    if (server) { await server.shutdown(); server = null; }
    process.env = originalEnv;
    // Restore only the console spies: vi.restoreAllMocks() would also drop the
    // implementations of the module mocks above.
    for (const spy of consoleSpies) spy.mockRestore();
  });

  describe('mode switch (B-series)', () => {
    it('token mode never loads the AuthPlane adapter and registers no metadata route (B1, B3, B4)', async () => {
      process.env.AUTH_TOKEN = 'a-token-that-is-at-least-32-characters-long';
      server = new SingleSessionHTTPServer();
      await server.start();
      expect(createAuthplaneVerifier).not.toHaveBeenCalled();
      expect(handler('get', PRM_PATH)).toBeNull();
      expect(handler('get', '/.well-known/oauth-protected-resource')).toBeNull();
    });

    it('token mode still requires AUTH_TOKEN (B2)', () => {
      delete process.env.AUTH_TOKEN;
      expect(() => new SingleSessionHTTPServer()).toThrow('No authentication token found or token is empty');
    });

    it('a misspelled AUTH_MODE refuses to start and names the variable (B6)', () => {
      process.env.AUTH_MODE = 'oauht';
      process.env.AUTH_TOKEN = 'a-token-that-is-at-least-32-characters-long';
      expect(() => new SingleSessionHTTPServer()).toThrow(/AUTH_MODE/);
      expect(createAuthplaneVerifier).not.toHaveBeenCalled();
    });

    it('oauth mode with AUTH_TOKEN still set starts and warns that it is ignored (B7)', async () => {
      oauthEnv();
      process.env.AUTH_TOKEN = 'leftover-token-that-is-at-least-32-characters';
      const { logger } = await import('../../../src/utils/logger');
      server = new SingleSessionHTTPServer();
      await server.start();
      expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('AUTH_TOKEN / AUTH_TOKEN_FILE are ignored'));
      // And the leftover token does not authenticate anything.
      const { req, res } = mockReqRes({ headers: { authorization: 'Bearer leftover-token-that-is-at-least-32-characters' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(401);
    });

    it('oauth mode without its settings fails at construction, before listening', () => {
      process.env.AUTH_MODE = 'oauth';
      expect(() => new SingleSessionHTTPServer()).toThrow(/AUTHPLANE_ISSUER/);
    });

    it('oauth mode fails start() when discovery fails, and the failure is the adapter error (F1)', async () => {
      oauthEnv();
      createAuthplaneVerifier.mockRejectedValueOnce(new Error('Could not initialise the authorization server client'));
      server = new SingleSessionHTTPServer();
      await expect(server.start()).rejects.toThrow(/Could not initialise/);
      expect(routes.post.length).toBe(0);
    });
  });

  describe('routes', () => {
    beforeEach(async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
    });

    it('serves the Protected Resource Metadata at the derived path and the root well-known path, publicly (H4)', async () => {
      for (const path of [PRM_PATH, '/.well-known/oauth-protected-resource']) {
        const h = handler('get', path);
        expect(h, path).toBeTruthy();
        const { req, res } = mockReqRes({ method: 'GET', path });
        await h(req, res);
        expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ authorization_servers: ['https://auth.example.com/'] }));
        expect(res.status).not.toHaveBeenCalledWith(401);
      }
    });

    it('/health stays public and minimal (H5)', async () => {
      const { req, res } = mockReqRes({ method: 'GET', path: '/health' });
      await handler('get', '/health')(req, res);
      expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ status: 'ok' }));
      expect(Object.keys(res.json.mock.calls[0][0]).sort()).toEqual(['status', 'timestamp', 'uptime', 'version']);
    });

    it('/ advertises OAuth 2.1 and where to find the metadata', async () => {
      const { req, res } = mockReqRes({ method: 'GET', path: '/' });
      await handler('get', '/')(req, res);
      expect(res.json.mock.calls[0][0].authentication).toMatchObject({
        type: 'OAuth 2.1',
        resource: 'https://mcp.example.com/mcp',
        resource_metadata: PRM_URL,
        authorization_servers: ['https://auth.example.com'],
      });
    });

    it.each([
      ['post', '/mcp'],
      ['get', '/mcp'],
      ['delete', '/mcp'],
      ['get', '/sse'],
      ['post', '/messages'],
    ] as const)('%s %s without a token → 401, repo body, challenge with resource_metadata (R1)', async (method, path) => {
      const { req, res } = mockReqRes({ method: method.toUpperCase(), path, body: INITIALIZE });
      await handler(method, path)(req, res);
      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(UNAUTHORIZED_BODY);
      expect(res.getHeader('WWW-Authenticate')).toBe(`Bearer realm="n8n-mcp", resource_metadata="${PRM_URL}"`);
      expect(transportCalls).toHaveLength(0);
    });

    it('a wrong scheme → 401 invalid_request (R2)', async () => {
      const { req, res } = mockReqRes({ headers: { authorization: 'Basic dXNlcjpwYXNz' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.getHeader('WWW-Authenticate')).toContain('error="invalid_request"');
    });

    it('a rejected token → 401 invalid_token, body unchanged (R5)', async () => {
      const { req, res } = mockReqRes({ headers: { authorization: 'Bearer nope' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(401);
      expect(res.json).toHaveBeenCalledWith(UNAUTHORIZED_BODY);
      expect(res.getHeader('WWW-Authenticate')).toContain('error="invalid_token"');
    });

    it('an unreachable authorization server → 503, never a pass (F2)', async () => {
      const { req, res } = mockReqRes({ headers: { authorization: 'Bearer down' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(503);
      expect(res.json).toHaveBeenCalledWith({ jsonrpc: '2.0', error: { code: -32001, message: 'Authorization server unavailable' }, id: null });
      expect(transportCalls).toHaveLength(0);
    });

    it('a token in the query string is not a credential (R12)', async () => {
      const { req, res } = mockReqRes({ path: '/mcp?access_token=good:alice:n8n:docs', query: { access_token: 'good:alice:n8n:docs' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(401);
    });

    it('a valid token reaches the transport with req.auth set for the tool handler (H1)', async () => {
      const { req, res } = mockReqRes({ headers: { authorization: ALICE }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(200);
      expect(transportCalls).toHaveLength(1);
      expect(transportCalls[0].auth).toEqual({
        token: 'good:alice:n8n:docs n8n:workflows:read',
        clientId: 'client-1',
        scopes: ['n8n:docs', 'n8n:workflows:read'],
        expiresAt: 1_900_000_000,
        extra: { sub: 'alice', jti: 'jti-alice', iss: 'https://auth.example.com/', scheme: 'Bearer' },
      });
      expect(fakeVerifier.verify).toHaveBeenCalledWith({
        method: 'POST',
        pathAndQuery: '/mcp',
        authorization: ALICE,
        dpop: undefined,
      });
    });

    it('GET /sse and POST /messages accept the same token (H3)', async () => {
      const sse = mockReqRes({ method: 'GET', path: '/sse', headers: { authorization: ALICE } });
      await handler('get', '/sse')(sse.req, sse.res);
      expect(sse.res.status).not.toHaveBeenCalledWith(401);

      const msg = mockReqRes({ path: '/messages?sessionId=sse-session-1', query: { sessionId: 'sse-session-1' }, headers: { authorization: ALICE }, body: TOOLS_LIST });
      await handler('post', '/messages')(msg.req, msg.res);
      expect(msg.res.writeHead).toHaveBeenCalledWith(202);
      expect(transportCalls.at(-1)?.auth?.extra?.sub).toBe('alice');
    });

    it('DPoP header is forwarded to the verifier (D1)', async () => {
      const { req, res } = mockReqRes({ headers: { authorization: ALICE, dpop: 'proof.jwt' }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(fakeVerifier.verify).toHaveBeenCalledWith(expect.objectContaining({ dpop: 'proof.jwt' }));
    });

    it('the rate limiter still wraps every gated route', () => {
      for (const [method, path] of [['post', '/mcp'], ['get', '/mcp'], ['delete', '/mcp'], ['get', '/sse'], ['post', '/messages']] as const) {
        const route = routes[method].find(r => r.path === path)!;
        expect(route.handlers.length, `${method} ${path}`).toBeGreaterThanOrEqual(2);
      }
    });

    it('CORS allows the DPoP request header and exposes WWW-Authenticate (I4)', async () => {
      const { req, res } = mockReqRes({ method: 'OPTIONS', path: '/mcp' });
      await runMiddleware(req, res);
      expect(res.getHeader('Access-Control-Allow-Headers')).toBe('Content-Type, Authorization, Accept, Mcp-Session-Id, DPoP');
      expect(res.getHeader('Access-Control-Expose-Headers')).toBe('Mcp-Session-Id, WWW-Authenticate');
      expect(res.sendStatus).toHaveBeenCalledWith(204);
    });

    it('shutdown closes the verifier', async () => {
      await server!.shutdown();
      server = null;
      expect(fakeVerifier.close).toHaveBeenCalled();
    });
  });

  describe('CORS in token mode is unchanged (B1)', () => {
    it('keeps the original header lists', async () => {
      process.env.AUTH_TOKEN = 'a-token-that-is-at-least-32-characters-long';
      server = new SingleSessionHTTPServer();
      await server.start();
      const { req, res } = mockReqRes({ method: 'OPTIONS', path: '/mcp' });
      await runMiddleware(req, res);
      expect(res.getHeader('Access-Control-Allow-Headers')).toBe('Content-Type, Authorization, Accept, Mcp-Session-Id');
      expect(res.getHeader('Access-Control-Expose-Headers')).toBe('Mcp-Session-Id');
    });
  });

  describe('session binding (T-series)', () => {
    async function openSession(authorization: string): Promise<string> {
      const { req, res } = mockReqRes({ headers: { authorization }, body: INITIALIZE });
      await handler('post', '/mcp')(req, res);
      expect(res.status).toHaveBeenCalledWith(200);
      const sid = res.getHeader('Mcp-Session-Id');
      expect(sid).toBeTruthy();
      return sid;
    }

    it('a session opened by Alice cannot be used with Bob\'s valid token (T1)', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);

      const bob = mockReqRes({ headers: { authorization: BOB, 'mcp-session-id': sid }, body: TOOLS_LIST });
      await handler('post', '/mcp')(bob.req, bob.res);
      expect(bob.res.status).toHaveBeenCalledWith(401);
      expect(bob.res.json).toHaveBeenCalledWith({ jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' }, id: 2 });
      expect(bob.res.getHeader('WWW-Authenticate')).toContain('error="invalid_token"');
      expect(bob.res.getHeader('WWW-Authenticate')).toContain(`resource_metadata="${PRM_URL}"`);
      expect(transportCalls.filter(c => c.body?.method === 'tools/list')).toHaveLength(0);

      const alice = mockReqRes({ headers: { authorization: ALICE, 'mcp-session-id': sid }, body: TOOLS_LIST });
      await handler('post', '/mcp')(alice.req, alice.res);
      expect(alice.res.status).toHaveBeenCalledWith(200);
    });

    it('the same subject with a fresh token (refresh) keeps the session', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);
      const refreshed = mockReqRes({ headers: { authorization: 'Bearer good:alice:n8n:docs', 'mcp-session-id': sid }, body: TOOLS_LIST });
      await handler('post', '/mcp')(refreshed.req, refreshed.res);
      expect(refreshed.res.status).toHaveBeenCalledWith(200);
    });

    it('MCP_AUTH_BIND_SESSION=false turns the check off', async () => {
      oauthEnv();
      process.env.MCP_AUTH_BIND_SESSION = 'false';
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);
      const bob = mockReqRes({ headers: { authorization: BOB, 'mcp-session-id': sid }, body: TOOLS_LIST });
      await handler('post', '/mcp')(bob.req, bob.res);
      expect(bob.res.status).toHaveBeenCalledWith(200);
    });

    it('a terminated session releases its binding', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);
      const del = mockReqRes({ method: 'DELETE', headers: { authorization: ALICE, 'mcp-session-id': sid } });
      await handler('delete', '/mcp')(del.req, del.res);
      expect(del.res.status).toHaveBeenCalledWith(204);
      expect((server as any).sessionBinding.size).toBe(0);
    });

    it('Bob cannot attach to the server-to-client stream of Alice\'s session (T2)', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);

      const before = transportCalls.length;
      const bob = mockReqRes({ method: 'GET', headers: { authorization: BOB, 'mcp-session-id': sid } });
      await handler('get', '/mcp')(bob.req, bob.res);
      expect(bob.res.status).toHaveBeenCalledWith(401);
      expect(bob.res.getHeader('WWW-Authenticate')).toContain('error="invalid_token"');
      // The transport never saw the request, so no stream was handed over.
      expect(transportCalls).toHaveLength(before);

      const alice = mockReqRes({ method: 'GET', headers: { authorization: ALICE, 'mcp-session-id': sid } });
      await handler('get', '/mcp')(alice.req, alice.res);
      expect(alice.res.status).not.toHaveBeenCalledWith(401);
    });

    it('Bob cannot terminate Alice\'s session (T3)', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sid = await openSession(ALICE);

      const bob = mockReqRes({ method: 'DELETE', headers: { authorization: BOB, 'mcp-session-id': sid } });
      await handler('delete', '/mcp')(bob.req, bob.res);
      expect(bob.res.status).toHaveBeenCalledWith(401);
      expect((server as any).transports[sid]).toBeDefined();

      const alice = mockReqRes({ method: 'DELETE', headers: { authorization: ALICE, 'mcp-session-id': sid } });
      await handler('delete', '/mcp')(alice.req, alice.res);
      expect(alice.res.status).toHaveBeenCalledWith(204);
    });

    it('legacy SSE sessions are bound too', async () => {
      oauthEnv();
      server = new SingleSessionHTTPServer();
      await server.start();
      const sse = mockReqRes({ method: 'GET', path: '/sse', headers: { authorization: ALICE } });
      await handler('get', '/sse')(sse.req, sse.res);

      const bob = mockReqRes({ path: '/messages?sessionId=sse-session-1', query: { sessionId: 'sse-session-1' }, headers: { authorization: BOB }, body: TOOLS_LIST });
      await handler('post', '/messages')(bob.req, bob.res);
      expect(bob.res.status).toHaveBeenCalledWith(401);
      expect(bob.res.writeHead).not.toHaveBeenCalled();
    });
  });

  describe('multi-tenant interplay (I-series)', () => {
    it('tenant headers are still required and validated after a successful OAuth check (I1)', async () => {
      oauthEnv();
      process.env.ENABLE_MULTI_TENANT = 'true';
      server = new SingleSessionHTTPServer();
      await server.start();

      const missing = mockReqRes({ headers: { authorization: ALICE }, body: INITIALIZE });
      await handler('post', '/mcp')(missing.req, missing.res);
      expect(missing.res.status).toHaveBeenCalledWith(400);
      expect(missing.res.json).toHaveBeenCalledWith(expect.objectContaining({ error: expect.objectContaining({ message: 'Multi-tenant headers required' }) }));

      const unauth = mockReqRes({ headers: { 'x-n8n-url': 'https://tenant.example.com', 'x-n8n-key': 'k' }, body: INITIALIZE });
      await handler('post', '/mcp')(unauth.req, unauth.res);
      expect(unauth.res.status).toHaveBeenCalledWith(401);
    });
  });
});
