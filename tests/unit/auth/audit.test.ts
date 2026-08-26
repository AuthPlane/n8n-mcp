import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';

const logger = vi.hoisted(() => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() }));
vi.mock('../../../src/utils/logger', () => ({ logger }));

import { AuthAudit, getAuthAudit, configureAuthAudit, resetAuthAudit } from '../../../src/auth/audit';

const flush = () => new Promise(resolve => setTimeout(resolve, 30));

describe('AuthAudit', () => {
  let dir: string;

  beforeEach(() => {
    vi.clearAllMocks();
    resetAuthAudit();
    dir = mkdtempSync(path.join(tmpdir(), 'n8n-mcp-audit-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('writes one structured record per event through the logger (A1)', () => {
    const audit = new AuthAudit({ enabled: true });
    audit.record('authenticated', { sub: 'alice', jti: 'j1', scheme: 'Bearer' });
    expect(logger.info).toHaveBeenCalledTimes(1);
    const [message, record] = logger.info.mock.calls[0];
    expect(message).toBe('[AUTH_AUDIT] authenticated');
    expect(record).toMatchObject({ event: 'authenticated', sub: 'alice', jti: 'j1', scheme: 'Bearer' });
    expect(typeof record.ts).toBe('string');
    expect(() => new Date(record.ts).toISOString()).not.toThrow();
  });

  it('does nothing when disabled', () => {
    new AuthAudit({ enabled: false }).record('auth_failed', { reason: 'invalid_token' });
    expect(logger.info).not.toHaveBeenCalled();
  });

  it('never records a token, whatever key it arrives under (A3)', () => {
    const audit = new AuthAudit({ enabled: true });
    audit.record('authenticated', {
      sub: 'alice',
      token: 'eyJ.secret',
      Authorization: 'Bearer eyJ.secret',
      access_token: 'x',
      dpop: 'proof',
      secret: 's',
    } as any);
    const record = logger.info.mock.calls[0][1];
    expect(JSON.stringify(record)).not.toMatch(/secret|proof|eyJ/);
    expect(record).toMatchObject({ sub: 'alice' });
  });

  it('drops undefined fields', () => {
    new AuthAudit({ enabled: true }).record('tool_call_authorized', { tool: 'x', sub: undefined });
    expect(logger.info.mock.calls[0][1]).not.toHaveProperty('sub');
  });

  it('appends line-delimited JSON to the audit file (A4)', async () => {
    const file = path.join(dir, 'audit.log');
    const audit = new AuthAudit({ enabled: true, file });
    audit.record('authenticated', { sub: 'alice' });
    audit.record('tool_call_denied_scope', { tool: 'n8n_delete_workflow', required: 'n8n:workflows:write', granted: ['n8n:docs'] });
    await flush();
    const lines = readFileSync(file, 'utf-8').trim().split('\n');
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0])).toMatchObject({ event: 'authenticated', sub: 'alice' });
    expect(JSON.parse(lines[1])).toMatchObject({ event: 'tool_call_denied_scope', granted: ['n8n:docs'] });
  });

  it('an unwritable audit file never breaks a request and warns once (A5)', async () => {
    const file = path.join(dir, 'missing-dir', 'audit.log');
    const audit = new AuthAudit({ enabled: true, file });
    expect(() => audit.record('authenticated', { sub: 'a' })).not.toThrow();
    expect(() => audit.record('authenticated', { sub: 'b' })).not.toThrow();
    await flush();
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(logger.info).toHaveBeenCalledTimes(2);
  });

  describe('process-wide instance', () => {
    it('is disabled unless AUTH_MODE=oauth', () => {
      expect(getAuthAudit({}).isEnabled).toBe(false);
      resetAuthAudit();
      expect(getAuthAudit({ AUTH_MODE: 'token', MCP_AUTH_AUDIT: 'true' }).isEnabled).toBe(false);
    });

    it('follows MCP_AUTH_AUDIT in oauth mode', () => {
      expect(getAuthAudit({ AUTH_MODE: 'oauth' }).isEnabled).toBe(true);
      resetAuthAudit();
      expect(getAuthAudit({ AUTH_MODE: 'oauth', MCP_AUTH_AUDIT: 'false' }).isEnabled).toBe(false);
    });

    it('configureAuthAudit replaces it', () => {
      getAuthAudit({});
      const configured = configureAuthAudit({ enabled: true });
      expect(getAuthAudit({})).toBe(configured);
      expect(getAuthAudit({}).isEnabled).toBe(true);
    });
  });
});
