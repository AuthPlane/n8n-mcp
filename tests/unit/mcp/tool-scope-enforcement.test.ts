/**
 * Per-tool scope enforcement in the CallToolRequestSchema handler
 * (AUTH_MODE=oauth). Drives the real `tools/call` handler with a synthetic
 * `extra.authInfo`, the way the MCP SDK transport does after the HTTP gate
 * set `req.auth`.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { N8NDocumentationMCPServer } from '../../../src/mcp/server';
import type { AdditionalTool } from '../../../src/types/additional-tools';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { resetAuthAudit } from '../../../src/auth/audit';

vi.mock('../../../src/database/database-adapter');
vi.mock('../../../src/database/node-repository');
vi.mock('../../../src/templates/template-service');
vi.mock('../../../src/utils/logger');

import { logger } from '../../../src/utils/logger';

class TestableServer extends N8NDocumentationMCPServer {
  public async call(name: string, args: Record<string, any>, authInfo?: AuthInfo): Promise<any> {
    const handler = (this as any).server._requestHandlers?.get('tools/call');
    if (!handler) throw new Error('tools/call handler not registered');
    return handler({ method: 'tools/call', params: { name, arguments: args } }, { authInfo });
  }
}

const auth = (...scopes: string[]): AuthInfo => ({
  token: 'opaque',
  clientId: 'client-1',
  scopes,
  expiresAt: 1_900_000_000,
  extra: { sub: 'alice', jti: 'jti-1' },
});

function hostTool(name: string) {
  const handler = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: 'ok' }] });
  const tool: AdditionalTool = {
    tool: { name, description: 'host tool', inputSchema: { type: 'object', properties: {} } },
    handler,
  };
  return { tool, handler };
}

function parse(result: any) {
  return JSON.parse(result.content[0].text);
}

describe('tool scope enforcement', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    process.env = { ...originalEnv, NODE_DB_PATH: ':memory:', MCP_MODE: 'http', AUTH_MODE: 'oauth' };
    delete process.env.DISABLED_TOOLS;
    delete process.env.MCP_AUTH_ENFORCE_SCOPES;
    resetAuthAudit();
    vi.clearAllMocks();
  });

  afterEach(() => {
    process.env = originalEnv;
    resetAuthAudit();
  });

  it('denies a read-scoped token on a write tool as a tool error, not a thrown error (S2)', async () => {
    const server = new TestableServer();
    const result = await server.call('n8n_create_workflow', { name: 'x', nodes: [], connections: {} }, auth('n8n:docs', 'n8n:workflows:read'));
    expect(result.isError).toBe(true);
    expect(parse(result)).toEqual({
      error: 'INSUFFICIENT_SCOPE',
      message: expect.stringContaining("requires scope 'n8n:workflows:write'"),
      tool: 'n8n_create_workflow',
      required_scope: 'n8n:workflows:write',
      granted_scopes: ['n8n:docs', 'n8n:workflows:read'],
    });
  });

  it('an unmapped tool needs the write scope and runs once it is granted (S3)', async () => {
    const { tool, handler } = hostTool('host_tool');
    const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });

    const denied = await server.call('host_tool', {}, auth('n8n:docs'));
    expect(denied.isError).toBe(true);
    expect(parse(denied).required_scope).toBe('n8n:workflows:write');
    expect(handler).not.toHaveBeenCalled();

    const allowed = await server.call('host_tool', {}, auth('n8n:workflows:write'));
    expect(allowed.isError).toBeUndefined();
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('operation-level scopes: list needs read, delete needs write, on the same tool', async () => {
    const server = new TestableServer();
    const readToken = auth('n8n:workflows:read');
    const list = await server.call('n8n_workflow_versions', { mode: 'list', workflowId: 'w1' }, readToken);
    // Past the scope check: whatever happens next is the tool's own business.
    expect(list.isError ? parse(list).error : undefined).not.toBe('INSUFFICIENT_SCOPE');
    const del = await server.call('n8n_workflow_versions', { mode: 'delete', workflowId: 'w1', versionId: 'v1' }, readToken);
    expect(del.isError).toBe(true);
    expect(parse(del)).toMatchObject({ error: 'INSUFFICIENT_SCOPE', required_scope: 'n8n:workflows:write' });
  });

  it('DISABLED_TOOLS still wins over scopes (S5)', async () => {
    process.env.DISABLED_TOOLS = 'host_tool';
    const { tool, handler } = hostTool('host_tool');
    const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });
    const result = await server.call('host_tool', {}, auth('n8n:workflows:write'));
    expect(result.isError).toBe(true);
    expect(parse(result).error).toBe('TOOL_DISABLED');
    expect(handler).not.toHaveBeenCalled();
  });

  it('a call without identity is refused while enforcement is on', async () => {
    const { tool, handler } = hostTool('host_tool');
    const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });
    const result = await server.call('host_tool', {}, undefined);
    expect(result.isError).toBe(true);
    expect(parse(result)).toMatchObject({ error: 'INSUFFICIENT_SCOPE', required_scope: 'n8n:workflows:write', granted_scopes: [] });
    expect(handler).not.toHaveBeenCalled();
  });

  it('MCP_AUTH_ENFORCE_SCOPES=false lets any authenticated call through (S6)', async () => {
    process.env.MCP_AUTH_ENFORCE_SCOPES = 'false';
    const { tool, handler } = hostTool('host_tool');
    const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });
    const result = await server.call('host_tool', {}, auth('n8n:docs'));
    expect(result.isError).toBeUndefined();
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('token mode and stdio are unaffected even with a bare call', async () => {
    const { tool, handler } = hostTool('host_tool');
    for (const env of [{ AUTH_MODE: 'token', MCP_MODE: 'http' }, { AUTH_MODE: 'oauth', MCP_MODE: 'stdio' }, {}]) {
      process.env = { ...originalEnv, NODE_DB_PATH: ':memory:', ...env } as NodeJS.ProcessEnv;
      const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });
      const result = await server.call('host_tool', {}, undefined);
      expect(result.isError, JSON.stringify(env)).toBeUndefined();
    }
    expect(handler).toHaveBeenCalledTimes(3);
  });

  it('writes audit records for denials and authorisations, without the token (A2, A3)', async () => {
    const { tool } = hostTool('host_tool');
    const server = new TestableServer(undefined, undefined, { additionalTools: [tool] });
    await server.call('host_tool', {}, auth('n8n:docs'));
    await server.call('host_tool', {}, auth('n8n:workflows:write'));

    const audits = (logger.info as any).mock.calls.filter((c: any[]) => String(c[0]).startsWith('[AUTH_AUDIT]'));
    expect(audits.map((c: any[]) => c[0])).toEqual([
      '[AUTH_AUDIT] tool_call_denied_scope',
      '[AUTH_AUDIT] tool_call_authorized',
    ]);
    expect(audits[0][1]).toMatchObject({ tool: 'host_tool', required: 'n8n:workflows:write', granted: ['n8n:docs'], sub: 'alice', jti: 'jti-1' });
    expect(audits[1][1]).toMatchObject({ tool: 'host_tool', sub: 'alice', jti: 'jti-1' });
    expect(JSON.stringify(audits)).not.toContain('opaque');
  });
});
