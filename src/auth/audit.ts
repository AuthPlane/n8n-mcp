/**
 * Audit trail for AUTH_MODE=oauth.
 *
 * One line-delimited JSON record per security-relevant event, written through
 * the existing logger and, optionally, appended to MCP_AUTH_AUDIT_FILE.
 * Records carry the token id (`jti`), never the token. Writing never throws
 * and never delays a request.
 */
import { appendFile } from 'fs/promises';
import { logger } from '../utils/logger';
import type { Env } from './types';

export type AuditEvent =
  | 'authenticated'
  | 'auth_failed'
  | 'session_bound'
  | 'session_mismatch'
  | 'tool_call_authorized'
  | 'tool_call_denied_scope'
  | 'tool_call_denied_identity';

export type AuditFields = Record<string, string | number | boolean | readonly string[] | undefined>;

/** Keys that must never appear in a record, whatever the caller passes. */
const FORBIDDEN_KEYS = new Set(['token', 'authorization', 'access_token', 'dpop', 'proof', 'secret']);

export interface AuthAuditOptions {
  enabled: boolean;
  file?: string;
}

export class AuthAudit {
  private readonly enabled: boolean;
  private readonly file?: string;
  private fileErrorLogged = false;
  /** Serializes file appends: concurrent appendFile calls may land out of order. */
  private writes: Promise<void> = Promise.resolve();

  constructor(options: AuthAuditOptions) {
    this.enabled = options.enabled;
    this.file = options.file;
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  record(event: AuditEvent, fields: AuditFields = {}): void {
    if (!this.enabled) return;
    try {
      const record: Record<string, unknown> = { ts: new Date().toISOString(), event };
      for (const [key, value] of Object.entries(fields)) {
        if (value === undefined || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;
        record[key] = value;
      }
      logger.info(`[AUTH_AUDIT] ${event}`, record);
      if (this.file) {
        const file = this.file;
        const line = JSON.stringify(record) + '\n';
        this.writes = this.writes.then(() =>
          appendFile(file, line).catch(err => {
            if (!this.fileErrorLogged) {
              this.fileErrorLogged = true;
              logger.warn('Audit file is not writable; records continue in the log only', {
                file,
                error: err instanceof Error ? err.message : String(err),
              });
            }
          })
        );
      }
    } catch (error) {
      // Auditing must never break a request.
      logger.debug('Audit record failed', { error: error instanceof Error ? error.message : String(error) });
    }
  }
}

let instance: AuthAudit | null = null;

/**
 * Process-wide audit instance. The HTTP server configures it from the
 * validated settings; the tool handler, which has no access to those, reads
 * the same environment lazily. Disabled unless AUTH_MODE=oauth.
 */
export function getAuthAudit(env: Env = process.env): AuthAudit {
  if (!instance) {
    const oauth = (env.AUTH_MODE ?? '').trim().toLowerCase() === 'oauth';
    const enabled = oauth && (env.MCP_AUTH_AUDIT ?? 'true').trim().toLowerCase() !== 'false';
    instance = new AuthAudit({ enabled, file: env.MCP_AUTH_AUDIT_FILE?.trim() || undefined });
  }
  return instance;
}

export function configureAuthAudit(options: AuthAuditOptions): AuthAudit {
  instance = new AuthAudit(options);
  return instance;
}

/** Test hook. */
export function resetAuthAudit(): void {
  instance = null;
}
