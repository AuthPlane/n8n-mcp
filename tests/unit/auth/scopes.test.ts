import { describe, it, expect } from 'vitest';
import {
  ALL_SCOPES,
  TOOL_SCOPES,
  READ_OPERATIONS,
  FALLBACK_SCOPE,
  SCOPE_DOCS,
  SCOPE_WORKFLOWS_READ,
  SCOPE_WORKFLOWS_WRITE,
  SCOPE_EXECUTIONS,
  SCOPE_CREDENTIALS,
  requiredScopeFor,
  isScopeEnforcementEnabled,
  configureScopeEnforcement,
  resetScopeEnforcement,
  checkToolScope,
} from '../../../src/auth/scopes';
import { n8nDocumentationToolsFinal } from '../../../src/mcp/tools';
import { n8nManagementTools, TOOL_OPERATION_PARAM } from '../../../src/mcp/tools-n8n-manager';
import type { Env } from '../../../src/auth/types';

const OAUTH_ENV: Env = { MCP_MODE: 'http', AUTH_MODE: 'oauth' };
const auth = (...scopes: string[]) => ({ token: 't', clientId: 'c', scopes });

describe('scope model (S1)', () => {
  it('every registered tool has an explicit scope', () => {
    const registered = [...n8nDocumentationToolsFinal, ...n8nManagementTools].map(t => t.name);
    const unmapped = registered.filter(name => !(name in TOOL_SCOPES));
    expect(unmapped).toEqual([]);
    // And the map does not carry tools that no longer exist.
    const stale = Object.keys(TOOL_SCOPES).filter(name => !registered.includes(name));
    expect(stale).toEqual([]);
  });

  it('every scope used is advertised', () => {
    for (const scope of Object.values(TOOL_SCOPES)) {
      expect(ALL_SCOPES).toContain(scope);
    }
    expect(ALL_SCOPES).toContain(FALLBACK_SCOPE);
  });

  it('pins the documentation tools to n8n:docs', () => {
    for (const t of n8nDocumentationToolsFinal) {
      expect(requiredScopeFor(t.name)).toBe(SCOPE_DOCS);
    }
  });

  it('pins the rest of the table', () => {
    expect(requiredScopeFor('n8n_list_workflows')).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_get_workflow')).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_validate_workflow')).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_health_check')).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_audit_instance')).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_create_workflow')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_update_full_workflow')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_update_partial_workflow')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_delete_workflow')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_autofix_workflow')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_deploy_template')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_executions')).toBe(SCOPE_EXECUTIONS);
    expect(requiredScopeFor('n8n_test_workflow')).toBe(SCOPE_EXECUTIONS);
    expect(requiredScopeFor('n8n_manage_credentials')).toBe(SCOPE_CREDENTIALS);
    expect(requiredScopeFor('n8n_manage_credentials', { action: 'list' })).toBe(SCOPE_CREDENTIALS);
  });

  it('read operations of multiplexed tools need the read scope, everything else the write scope', () => {
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'list' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'get' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'rollback' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'delete' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'prune' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_manage_folders', { action: 'get' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_manage_folders', { action: 'delete' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_manage_datatable', { action: 'listTables' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_manage_datatable', { action: 'getRows' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_manage_datatable', { action: 'deleteRows' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_evaluations', { action: 'list_runs' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_evaluations', { action: 'run' })).toBe(SCOPE_WORKFLOWS_WRITE);
  });

  it('operation matching is case-insensitive', () => {
    expect(requiredScopeFor('n8n_manage_datatable', { action: 'LISTTABLES' })).toBe(SCOPE_WORKFLOWS_READ);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'LIST' })).toBe(SCOPE_WORKFLOWS_READ);
  });

  it('a missing, unknown or non-string operation falls back to the write scope (fail closed)', () => {
    expect(requiredScopeFor('n8n_workflow_versions')).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_workflow_versions', {})).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: 'whatever' })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_workflow_versions', { mode: ['list'] as unknown as string })).toBe(SCOPE_WORKFLOWS_WRITE);
    expect(requiredScopeFor('n8n_manage_folders', { mode: 'list' })).toBe(SCOPE_WORKFLOWS_WRITE); // wrong parameter name
  });

  it('read operations reference real enum values of the tool', () => {
    for (const [tool, ops] of Object.entries(READ_OPERATIONS)) {
      const def = n8nManagementTools.find(t => t.name === tool);
      expect(def, `${tool} exists`).toBeTruthy();
      const param = tool === 'n8n_manage_datatable' ? 'action' : TOOL_OPERATION_PARAM[tool];
      const allowed: string[] = (def!.inputSchema as any).properties[param].enum.map((v: string) => v.toLowerCase());
      for (const op of ops) {
        expect(allowed, `${tool}.${op}`).toContain(op);
      }
    }
  });

  it('an unmapped tool needs the strictest scope (S3)', () => {
    expect(requiredScopeFor('some_future_tool')).toBe(FALLBACK_SCOPE);
    expect(FALLBACK_SCOPE).toBe(SCOPE_WORKFLOWS_WRITE);
  });
});

describe('isScopeEnforcementEnabled', () => {
  it('is on only for the HTTP server in oauth mode', () => {
    expect(isScopeEnforcementEnabled({})).toBe(false);
    expect(isScopeEnforcementEnabled({ MCP_MODE: 'http' })).toBe(false);
    expect(isScopeEnforcementEnabled({ MCP_MODE: 'stdio', AUTH_MODE: 'oauth' })).toBe(false);
    expect(isScopeEnforcementEnabled({ MCP_MODE: 'http', AUTH_MODE: 'token' })).toBe(false);
    expect(isScopeEnforcementEnabled(OAUTH_ENV)).toBe(true);
    expect(isScopeEnforcementEnabled({ MCP_MODE: 'http', AUTH_MODE: ' OAUTH ' })).toBe(true);
  });

  it('MCP_AUTH_ENFORCE_SCOPES=false turns it off (S6)', () => {
    expect(isScopeEnforcementEnabled({ ...OAUTH_ENV, MCP_AUTH_ENFORCE_SCOPES: 'false' })).toBe(false);
    expect(isScopeEnforcementEnabled({ ...OAUTH_ENV, MCP_AUTH_ENFORCE_SCOPES: 'true' })).toBe(true);
  });

  it('an explicit signal from the HTTP server wins over the environment sniff (S7)', () => {
    // Without it, an embedder that builds the server directly in oauth mode
    // but never sets MCP_MODE would run with enforcement silently off.
    try {
      configureScopeEnforcement(true);
      expect(isScopeEnforcementEnabled({})).toBe(true);
      expect(checkToolScope('n8n_delete_workflow', {}, auth('n8n:docs'), {})).toMatchObject({
        reason: 'missing_scope',
        required: 'n8n:workflows:write',
      });

      configureScopeEnforcement(false);
      expect(isScopeEnforcementEnabled(OAUTH_ENV)).toBe(false);
      expect(checkToolScope('n8n_delete_workflow', {}, auth('n8n:docs'), OAUTH_ENV)).toBeNull();
    } finally {
      resetScopeEnforcement();
    }
    expect(isScopeEnforcementEnabled(OAUTH_ENV)).toBe(true);
  });
});

describe('checkToolScope', () => {
  it('allows everything when enforcement is off, even without an identity', () => {
    expect(checkToolScope('n8n_delete_workflow', {}, undefined, {})).toBeNull();
    expect(checkToolScope('n8n_delete_workflow', {}, undefined, { ...OAUTH_ENV, MCP_AUTH_ENFORCE_SCOPES: 'false' })).toBeNull();
  });

  it('allows a call whose required scope is granted', () => {
    expect(checkToolScope('search_nodes', {}, auth('n8n:docs'), OAUTH_ENV)).toBeNull();
    expect(checkToolScope('n8n_workflow_versions', { mode: 'list' }, auth('n8n:workflows:read'), OAUTH_ENV)).toBeNull();
  });

  it('denies a read token on a write tool, naming both sides (S2)', () => {
    const denial = checkToolScope('n8n_create_workflow', {}, auth('n8n:docs', 'n8n:workflows:read'), OAUTH_ENV);
    expect(denial).toEqual({
      reason: 'missing_scope',
      required: 'n8n:workflows:write',
      granted: ['n8n:docs', 'n8n:workflows:read'],
    });
  });

  it('a write scope does not imply the read scope — scopes are flat', () => {
    expect(checkToolScope('n8n_list_workflows', {}, auth('n8n:workflows:write'), OAUTH_ENV)).toMatchObject({
      required: 'n8n:workflows:read',
    });
  });

  it('denies when enforcement is on but no identity was attached', () => {
    expect(checkToolScope('search_nodes', {}, undefined, OAUTH_ENV)).toEqual({
      reason: 'no_identity',
      required: 'n8n:docs',
      granted: [],
    });
  });

  it('never throws on odd inputs', () => {
    expect(() => checkToolScope('', undefined, { token: 't', clientId: 'c', scopes: undefined as any }, OAUTH_ENV)).not.toThrow();
    expect(checkToolScope('', undefined, { token: 't', clientId: 'c', scopes: undefined as any }, OAUTH_ENV)).toMatchObject({ reason: 'missing_scope' });
  });
});
