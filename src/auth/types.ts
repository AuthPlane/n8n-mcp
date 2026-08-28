/**
 * Provider-neutral types for the OAuth 2.1 resource-server mode (AUTH_MODE=oauth).
 *
 * Nothing in this file imports an authorization-server SDK. The HTTP server
 * and the tool handler only depend on these shapes; `./authplane.ts` is the
 * single module that implements `TokenVerifier` against `@authplane/*`, and
 * tests implement it with fakes.
 */
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';

export type AuthScheme = 'Bearer' | 'DPoP';

/**
 * Environment read by the auth modules. Deliberately looser than
 * `NodeJS.ProcessEnv`: the repository augments that interface with required
 * test-only keys (`types/test-env.d.ts` makes `NODE_ENV` mandatory), which
 * would force every caller passing a small literal to pad it out. `process.env`
 * is assignable to this type.
 */
export type Env = Record<string, string | undefined>;

/**
 * The verified caller of a request. Every field has been checked
 * cryptographically by the verifier; nothing here comes from the client
 * unvalidated.
 */
export interface Identity {
  /** Token subject (user or service account). */
  sub: string;
  /** OAuth client the token was issued to. */
  clientId: string;
  /** Granted scopes. */
  scopes: readonly string[];
  /** Token id — the handle an operator uses to correlate audit records. */
  jti: string;
  issuer: string;
  /** Unix epoch seconds. */
  expiresAt: number;
  /** How the token was presented. `DPoP` only when a valid proof bound it. */
  scheme: AuthScheme;
  /** JWK thumbprint the token is bound to, when DPoP-bound. */
  dpopJkt?: string;
}

/** The parts of an HTTP request a verifier needs. Kept minimal so tests can fake it. */
export interface VerifyRequest {
  method: string;
  /** Path and query of the request, e.g. `/mcp` or `/messages?sessionId=abc`. */
  pathAndQuery: string;
  authorization?: string;
  dpop?: string | string[];
}

export type VerifyFailureReason =
  | 'no_auth_header'
  | 'invalid_auth_format'
  | 'invalid_token'
  | 'as_unavailable';

export type VerifyResult =
  | { ok: true; identity: Identity; token: string }
  | {
      ok: false;
      /** 401 for any credential problem, 503 when the authorization server cannot be reached. */
      status: 401 | 503;
      reason: VerifyFailureReason;
      /** Complete `WWW-Authenticate` value to send. */
      challenge: string;
      /** Short, client-safe description for logs. Never contains the token. */
      detail: string;
    };

export interface TokenVerifier {
  /** Canonical resource URI; equals the token `aud` this server accepts. */
  readonly resource: string;
  /** RFC 9728 path for the Protected Resource Metadata document, e.g. `/.well-known/oauth-protected-resource/mcp`. */
  readonly protectedResourceMetadataPath: string;
  /** Absolute URL of the same document — what goes into `resource_metadata` in challenges. */
  readonly protectedResourceMetadataUrl: string;
  protectedResourceMetadata(): Record<string, unknown>;
  verify(req: VerifyRequest): Promise<VerifyResult>;
  close(): Promise<void>;
}

/**
 * Project an `Identity` onto the MCP SDK's `AuthInfo`. Setting `req.auth` to
 * this value makes `StreamableHTTPServerTransport` and `SSEServerTransport`
 * forward it to request handlers as `extra.authInfo`.
 */
export function toAuthInfo(identity: Identity, token: string): AuthInfo {
  return {
    token,
    clientId: identity.clientId,
    scopes: [...identity.scopes],
    expiresAt: identity.expiresAt,
    extra: {
      sub: identity.sub,
      jti: identity.jti,
      iss: identity.issuer,
      scheme: identity.scheme,
    },
  };
}

/** Read the fields the tool handler and audit trail need back out of `extra.authInfo`. */
export function identityFromAuthInfo(authInfo: AuthInfo | undefined): Pick<Identity, 'sub' | 'clientId' | 'jti' | 'scopes'> | undefined {
  if (!authInfo) return undefined;
  const extra = authInfo.extra ?? {};
  return {
    sub: typeof extra.sub === 'string' ? extra.sub : '',
    clientId: authInfo.clientId,
    jti: typeof extra.jti === 'string' ? extra.jti : '',
    scopes: authInfo.scopes ?? [],
  };
}
