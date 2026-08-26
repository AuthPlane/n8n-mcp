/**
 * Tool → OAuth scope mapping for AUTH_MODE=oauth.
 *
 * Scopes narrow what an authenticated caller may do; they never widen it.
 * DISABLED_TOOLS and DISABLED_TOOL_OPERATIONS are evaluated first by the
 * tool handler. A tool that is not in the map falls back to the write scope
 * (fail closed).
 */
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { TOOL_OPERATION_PARAM } from '../mcp/tools-n8n-manager';
import type { Env } from './types';

export const SCOPE_DOCS = 'n8n:docs';
export const SCOPE_WORKFLOWS_READ = 'n8n:workflows:read';
export const SCOPE_WORKFLOWS_WRITE = 'n8n:workflows:write';
export const SCOPE_EXECUTIONS = 'n8n:executions';
export const SCOPE_CREDENTIALS = 'n8n:credentials';

export const ALL_SCOPES: readonly string[] = [
  SCOPE_DOCS,
  SCOPE_WORKFLOWS_READ,
  SCOPE_WORKFLOWS_WRITE,
  SCOPE_EXECUTIONS,
  SCOPE_CREDENTIALS,
];

/** Scope used for any tool that is not listed in TOOL_SCOPES. */
export const FALLBACK_SCOPE = SCOPE_WORKFLOWS_WRITE;

/**
 * Tool-level scope. For multiplexed tools (see READ_OPERATIONS) this is the
 * scope of the write operations; read operations map to SCOPE_WORKFLOWS_READ.
 */
export const TOOL_SCOPES: Readonly<Record<string, string>> = {
  // Documentation and validation — offline, no n8n instance involved.
  search_nodes: SCOPE_DOCS,
  get_node: SCOPE_DOCS,
  validate_node: SCOPE_DOCS,
  validate_workflow: SCOPE_DOCS,
  search_templates: SCOPE_DOCS,
  get_template: SCOPE_DOCS,
  tools_documentation: SCOPE_DOCS,

  // Management — read.
  n8n_list_workflows: SCOPE_WORKFLOWS_READ,
  n8n_get_workflow: SCOPE_WORKFLOWS_READ,
  n8n_validate_workflow: SCOPE_WORKFLOWS_READ,
  n8n_health_check: SCOPE_WORKFLOWS_READ,
  n8n_audit_instance: SCOPE_WORKFLOWS_READ,

  // Management — write (multiplexed tools: write operations).
  n8n_create_workflow: SCOPE_WORKFLOWS_WRITE,
  n8n_update_full_workflow: SCOPE_WORKFLOWS_WRITE,
  n8n_update_partial_workflow: SCOPE_WORKFLOWS_WRITE,
  n8n_delete_workflow: SCOPE_WORKFLOWS_WRITE,
  n8n_autofix_workflow: SCOPE_WORKFLOWS_WRITE,
  n8n_deploy_template: SCOPE_WORKFLOWS_WRITE,
  n8n_workflow_versions: SCOPE_WORKFLOWS_WRITE,
  n8n_manage_folders: SCOPE_WORKFLOWS_WRITE,
  n8n_manage_datatable: SCOPE_WORKFLOWS_WRITE,
  n8n_evaluations: SCOPE_WORKFLOWS_WRITE,

  // Executions.
  n8n_executions: SCOPE_EXECUTIONS,
  n8n_test_workflow: SCOPE_EXECUTIONS,

  // Credentials.
  n8n_manage_credentials: SCOPE_CREDENTIALS,
};

/**
 * Read operations of multiplexed tools (lowercase). A call whose operation
 * value is in this set needs SCOPE_WORKFLOWS_READ; anything else — including a
 * missing or unknown operation — needs the tool's write scope.
 */
export const READ_OPERATIONS: Readonly<Record<string, ReadonlySet<string>>> = {
  n8n_workflow_versions: new Set(['list', 'get']),
  n8n_manage_folders: new Set(['list', 'get']),
  n8n_manage_datatable: new Set(['listtables', 'gettable', 'getrows']),
  n8n_evaluations: new Set(['list_runs', 'get_run', 'list_cases']),
};

/**
 * Argument that carries the operation for multiplexed tools. Extends the
 * repo's TOOL_OPERATION_PARAM (used by DISABLED_TOOL_OPERATIONS) with the
 * tools that are multiplexed but not eligible for that filter.
 */
const OPERATION_PARAM: Readonly<Record<string, string>> = {
  ...TOOL_OPERATION_PARAM,
  n8n_manage_datatable: 'action',
};

/** The scope a call to `tool` with `args` requires. */
export function requiredScopeFor(tool: string, args?: Record<string, unknown>): string {
  const base = TOOL_SCOPES[tool] ?? FALLBACK_SCOPE;
  const readOps = READ_OPERATIONS[tool];
  if (!readOps) return base;

  const param = OPERATION_PARAM[tool];
  const op = param && args ? args[param] : undefined;
  if (typeof op === 'string' && readOps.has(op.toLowerCase())) {
    return SCOPE_WORKFLOWS_READ;
  }
  return base;
}

/**
 * Set by the HTTP server once it knows it is running in oauth mode. The tool
 * handler cannot see the validated settings, and the environment sniff below
 * would fail *open* for an embedder that constructs the server directly
 * without setting MCP_MODE. An explicit signal removes that failure mode.
 */
let enforcementOverride: boolean | null = null;

/** Arm or disarm scope enforcement explicitly. Called from validateOAuthEnvironment. */
export function configureScopeEnforcement(enabled: boolean): void {
  enforcementOverride = enabled;
}

/** Test hook. */
export function resetScopeEnforcement(): void {
  enforcementOverride = null;
}

/**
 * Scope enforcement applies only to the HTTP server in oauth mode. stdio mode
 * and embedders (mcp-engine) have no bearer token and are unaffected.
 */
export function isScopeEnforcementEnabled(env: Env = process.env): boolean {
  if (enforcementOverride !== null) return enforcementOverride;
  return (
    env.MCP_MODE === 'http' &&
    (env.AUTH_MODE ?? '').trim().toLowerCase() === 'oauth' &&
    (env.MCP_AUTH_ENFORCE_SCOPES ?? 'true').trim().toLowerCase() !== 'false'
  );
}

export interface ScopeDenial {
  reason: 'missing_scope' | 'no_identity';
  required: string;
  granted: string[];
}

/**
 * Decide whether a tool call is authorized. Returns `null` when it is, or a
 * denial the handler turns into a JSON-RPC tool error (`isError: true`).
 * Never throws: a thrown error would become a JSON-RPC error response and,
 * on some clients, a hung request.
 */
export function checkToolScope(
  tool: string,
  args: Record<string, unknown> | undefined,
  authInfo: AuthInfo | undefined,
  env: Env = process.env
): ScopeDenial | null {
  if (!isScopeEnforcementEnabled(env)) return null;

  const required = requiredScopeFor(tool, args);
  if (!authInfo) {
    // Enforcement is on but the transport did not attach an identity. This
    // should not happen behind the HTTP gate; refusing is the safe answer.
    return { reason: 'no_identity', required, granted: [] };
  }
  const granted = authInfo.scopes ?? [];
  if (granted.includes(required)) return null;
  return { reason: 'missing_scope', required, granted: [...granted] };
}
