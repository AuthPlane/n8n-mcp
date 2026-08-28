/**
 * Configuration for the authentication mode of the HTTP server.
 *
 * AUTH_MODE=token (default) keeps the shared AUTH_TOKEN behaviour unchanged.
 * AUTH_MODE=oauth turns the server into an OAuth 2.1 resource server; the
 * settings below are only read in that mode. Any invalid value is a fatal,
 * named error — the server never falls back to a different mode.
 */
import { ALL_SCOPES } from './scopes';
import type { Env } from './types';

export type { Env };

export type AuthMode = 'token' | 'oauth';
export type DpopMode = 'off' | 'optional' | 'required';

export class AuthConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthConfigError';
  }
}

export interface OAuthSettings {
  /** Authorization server issuer URL (AUTHPLANE_ISSUER). */
  issuer: string;
  /** Canonical resource URI — the token `aud` this server accepts. */
  resource: string;
  /** Scopes advertised in the Protected Resource Metadata document. */
  scopes: string[];
  allowedAlgorithms: string[];
  clockSkewSeconds: number;
  /** Realm in WWW-Authenticate challenges. */
  realm: string;
  /** Allows http:// issuers and relaxes outbound SSRF checks. Local development only. */
  devMode: boolean;
  clientId?: string;
  clientSecret?: string;
  enforceScopes: boolean;
  dpop: DpopMode;
  /** Introspect every token at the authorization server; unreachable AS rejects the request. */
  revocationCheck: boolean;
  /** Bind each MCP session to the subject that opened it. */
  bindSession: boolean;
  audit: boolean;
  auditFile?: string;
  /** Non-fatal findings the server logs at startup. */
  warnings: string[];
}

export function parseAuthMode(env: Env = process.env): AuthMode {
  const raw = env.AUTH_MODE;
  if (raw === undefined || raw.trim() === '') return 'token';
  const value = raw.trim().toLowerCase();
  if (value === 'token' || value === 'oauth') return value;
  throw new AuthConfigError(
    `AUTH_MODE must be "token" or "oauth" (got "${raw}"). Refusing to start rather than guess.`
  );
}

/**
 * Canonical form of a resource URI: absolute URL, lowercase scheme and host,
 * no query, no fragment, no trailing slash on a non-root path. A root path
 * stays `https://host/` because that is the only form `URL` can express.
 */
export function canonicalizeResource(raw: string, source: string): string {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new AuthConfigError(`${source} must be an absolute URL (got "${raw}")`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new AuthConfigError(`${source} must use http or https (got "${raw}")`);
  }
  if (url.search || url.hash) {
    throw new AuthConfigError(`${source} must not contain a query string or fragment (got "${raw}")`);
  }
  const path = url.pathname === '/' ? '/' : url.pathname.replace(/\/+$/, '');
  return `${url.origin}${path}`;
}

function parseBool(env: Env, name: string, defaultValue: boolean): boolean {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const value = raw.trim().toLowerCase();
  if (value === 'true' || value === '1' || value === 'yes') return true;
  if (value === 'false' || value === '0' || value === 'no') return false;
  throw new AuthConfigError(`${name} must be true or false (got "${raw}")`);
}

function parseEnum<T extends string>(env: Env, name: string, allowed: readonly T[], defaultValue: T): T {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const value = raw.trim().toLowerCase() as T;
  if (allowed.includes(value)) return value;
  throw new AuthConfigError(`${name} must be one of ${allowed.join(', ')} (got "${raw}")`);
}

function parseNonNegativeInt(env: Env, name: string, defaultValue: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const value = Number(raw.trim());
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new AuthConfigError(`${name} must be an integer between 0 and ${max} (got "${raw}")`);
  }
  return value;
}

function parseList(env: Env, name: string, defaultValue: readonly string[]): string[] {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return [...defaultValue];
  const items = raw.split(',').map(s => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new AuthConfigError(`${name} must be a comma-separated list (got "${raw}")`);
  }
  return items;
}

/**
 * Read and validate the oauth-mode settings. Throws AuthConfigError with the
 * variable name in the message for anything that would otherwise fail later
 * or, worse, fail open.
 */
export function loadOAuthSettings(env: Env = process.env): OAuthSettings {
  const warnings: string[] = [];

  const issuerRaw = env.AUTHPLANE_ISSUER;
  if (!issuerRaw || issuerRaw.trim() === '') {
    throw new AuthConfigError('AUTH_MODE=oauth requires AUTHPLANE_ISSUER (the authorization server URL)');
  }
  // Issuer identifiers (RFC 8414 §2) carry no trailing slash; the SDK derives
  // the discovery URL from this string.
  const issuer = canonicalizeResource(issuerRaw, 'AUTHPLANE_ISSUER').replace(/\/+$/, '');

  const devMode = parseBool(env, 'AUTHPLANE_DEV_MODE', false);
  if (issuer.startsWith('http:') && !devMode) {
    throw new AuthConfigError(
      'AUTHPLANE_ISSUER uses http://. Set AUTHPLANE_DEV_MODE=true for local development, or use an https:// issuer.'
    );
  }

  let resource: string;
  if (env.AUTHPLANE_RESOURCE && env.AUTHPLANE_RESOURCE.trim() !== '') {
    resource = canonicalizeResource(env.AUTHPLANE_RESOURCE, 'AUTHPLANE_RESOURCE');
  } else {
    const base = env.BASE_URL || env.PUBLIC_URL;
    if (!base || base.trim() === '') {
      throw new AuthConfigError(
        'AUTH_MODE=oauth requires the canonical resource URI: set AUTHPLANE_RESOURCE, or BASE_URL/PUBLIC_URL (then the resource is <BASE_URL>/mcp)'
      );
    }
    resource = canonicalizeResource(`${base.trim().replace(/\/+$/, '')}/mcp`, 'BASE_URL/PUBLIC_URL');
  }
  if (resource.startsWith('http:') && !devMode) {
    throw new AuthConfigError(
      'The resource URI uses http://. Set AUTHPLANE_DEV_MODE=true for local development, or serve over https.'
    );
  }

  const scopes = parseList(env, 'AUTHPLANE_SCOPES', ALL_SCOPES);

  const allowedAlgorithms = parseList(env, 'AUTHPLANE_ALLOWED_ALGORITHMS', ['ES256', 'RS256']).map(a => a.toUpperCase());
  for (const alg of allowedAlgorithms) {
    if (alg === 'NONE' || alg.startsWith('HS')) {
      throw new AuthConfigError(`AUTHPLANE_ALLOWED_ALGORITHMS must not contain "${alg}"`);
    }
  }

  const clockSkewSeconds = parseNonNegativeInt(env, 'AUTHPLANE_CLOCK_SKEW_SECONDS', 30, 300);
  const realm = (env.AUTHPLANE_REALM && env.AUTHPLANE_REALM.trim()) || 'n8n-mcp';

  const clientId = env.AUTHPLANE_CLIENT_ID?.trim() || undefined;
  const clientSecret = env.AUTHPLANE_CLIENT_SECRET?.trim() || undefined;
  if ((clientId && !clientSecret) || (!clientId && clientSecret)) {
    throw new AuthConfigError('AUTHPLANE_CLIENT_ID and AUTHPLANE_CLIENT_SECRET must be set together');
  }

  const enforceScopes = parseBool(env, 'MCP_AUTH_ENFORCE_SCOPES', true);
  if (!enforceScopes) {
    warnings.push('MCP_AUTH_ENFORCE_SCOPES=false: any authenticated caller may invoke any tool.');
  }

  const dpop = parseEnum<DpopMode>(env, 'MCP_AUTH_DPOP', ['off', 'optional', 'required'], 'off');
  if (dpop === 'required') {
    warnings.push('MCP_AUTH_DPOP=required: clients that cannot produce DPoP proofs (most MCP clients today) will be refused.');
  }

  const revocationCheck = parseBool(env, 'MCP_AUTH_REVOCATION_CHECK', false);
  if (revocationCheck && !clientId) {
    throw new AuthConfigError(
      'MCP_AUTH_REVOCATION_CHECK=true requires AUTHPLANE_CLIENT_ID and AUTHPLANE_CLIENT_SECRET (introspection is authenticated)'
    );
  }

  const bindSession = parseBool(env, 'MCP_AUTH_BIND_SESSION', true);
  const audit = parseBool(env, 'MCP_AUTH_AUDIT', true);
  const auditFile = env.MCP_AUTH_AUDIT_FILE?.trim() || undefined;

  return {
    issuer,
    resource,
    scopes,
    allowedAlgorithms,
    clockSkewSeconds,
    realm,
    devMode,
    clientId,
    clientSecret,
    enforceScopes,
    dpop,
    revocationCheck,
    bindSession,
    audit,
    auditFile,
    warnings,
  };
}
