/**
 * AuthPlane implementation of `TokenVerifier`.
 *
 * This is the only module in the repository that imports `@authplane/*`. It
 * is loaded lazily by the HTTP server when AUTH_MODE=oauth, so token mode
 * never touches these packages.
 *
 * Uses `@authplane/sdk` directly rather than `authplaneMcpAuth()` from
 * `@authplane/mcp`: that helper writes its own 401 body and does not forward
 * `failClosed` to the resource, and this server needs to keep its JSON-RPC
 * error shape and fail closed on revocation checks.
 */
import { AuthplaneClient, IntrospectionRevocation } from '@authplane/mcp';
import {
  AuthplaneError,
  DPoPError,
  DPoPNotSupported,
  MultipleDPoPProofs,
  httpStatus,
  extractBearerToken,
  extractDpopHeaderValues,
  buildDPoPRequestContext,
  TokenMissing,
  TokenRevoked,
  type AuthplaneResource,
  type AuthplaneResourceOptions,
  type DPoPAlgorithm,
  type DPoPRequestContext,
  type InboundDPoPOptions,
} from '@authplane/sdk/core';
import type { OAuthSettings } from './config';
import type { Identity, TokenVerifier, VerifyFailureReason, VerifyRequest, VerifyResult } from './types';
import { buildBearerChallenge, quoteChallengeParam, type AuthFailureReason } from '../utils/auth';
import { logger } from '../utils/logger';

export class AuthStartupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthStartupError';
  }
}

const SCHEME_RE = /^(bearer|dpop)\s/i;

class AuthplaneVerifier implements TokenVerifier {
  readonly resource: string;
  readonly protectedResourceMetadataPath: string;
  readonly protectedResourceMetadataUrl: string;
  private readonly resourceOrigin: string;

  constructor(
    private readonly client: AuthplaneClient,
    private readonly resourceServer: AuthplaneResource,
    private readonly settings: OAuthSettings
  ) {
    this.resource = settings.resource;
    this.protectedResourceMetadataUrl = resourceServer.prmDocumentUrl();
    this.protectedResourceMetadataPath = new URL(this.protectedResourceMetadataUrl).pathname;
    const parsed = new URL(settings.resource);
    this.resourceOrigin = `${parsed.protocol}//${parsed.host}`;
  }

  protectedResourceMetadata(): Record<string, unknown> {
    return { ...this.resourceServer.prmResponse() };
  }

  async verify(req: VerifyRequest): Promise<VerifyResult> {
    const header = req.authorization;
    if (!header || header.trim() === '') {
      return this.fail(401, 'no_auth_header', this.challenge('no_auth_header'), 'no Authorization header');
    }

    const schemeMatch = SCHEME_RE.exec(header);
    const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : undefined;
    if (!scheme || (scheme === 'dpop' && this.settings.dpop === 'off')) {
      return this.fail(401, 'invalid_auth_format', this.challenge('invalid_auth_format'), 'unsupported authentication scheme');
    }

    try {
      const token = extractBearerToken(header);

      let dpopRequest: DPoPRequestContext | undefined;
      if (this.settings.dpop !== 'off') {
        const proofs = extractDpopHeaderValues(req.dpop);
        if (proofs.length > 0) {
          // RFC 9449 §4.3: `htu` is origin + path. The origin comes from the
          // configured resource, never from Host or X-Forwarded-* headers.
          const pathAndQuery = req.pathAndQuery.startsWith('/') ? req.pathAndQuery : `/${req.pathAndQuery}`;
          dpopRequest = buildDPoPRequestContext({
            method: req.method,
            url: `${this.resourceOrigin}${pathAndQuery}`,
            dpopHeaderValues: proofs,
          });
        }
      }

      const claims = await this.resourceServer.verify(token, { dpopRequest });
      const identity: Identity = {
        sub: claims.sub,
        clientId: claims.clientId,
        scopes: [...claims.scopes],
        jti: claims.jti,
        issuer: claims.issuer,
        expiresAt: claims.expiresAt,
        scheme: claims.dpopProof ? 'DPoP' : 'Bearer',
        dpopJkt: claims.dpopProof?.jkt,
      };
      return { ok: true, identity, token };
    } catch (error) {
      return this.classify(error);
    }
  }

  async close(): Promise<void> {
    try {
      await this.resourceServer.close();
    } finally {
      await this.client.close();
    }
  }

  private fail(status: 401 | 503, reason: VerifyFailureReason, challenge: string, detail: string): VerifyResult {
    return { ok: false, status, reason, challenge, detail };
  }

  /**
   * WWW-Authenticate for a request that was not DPoP-bound. Extends the
   * repo's Bearer challenge (#767) with `resource_metadata` (RFC 9728 §5.1).
   * When DPoP is accepted, a second `DPoP algs="..."` challenge advertises it
   * (RFC 9449 §7.1); when DPoP is required, only the DPoP challenge is sent.
   */
  private challenge(reason: AuthFailureReason): string {
    if (this.settings.dpop === 'required') {
      return this.dpopChallenge(reason === 'no_auth_header' ? undefined : 'invalid_token');
    }
    const bearer = buildBearerChallenge(reason, this.settings.realm, { resourceMetadata: this.protectedResourceMetadataUrl });
    return this.settings.dpop === 'optional' ? `${bearer}, DPoP algs="${this.algs()}"` : bearer;
  }

  /**
   * DPoP-scheme challenge (RFC 9449 §7.1). `error_description` is fixed text:
   * the SDK's messages can carry parser internals, which do not belong on the
   * wire.
   */
  private dpopChallenge(code?: 'invalid_token' | 'invalid_dpop_proof'): string {
    const parts = [`DPoP realm="${quoteChallengeParam(this.settings.realm)}"`];
    if (code) {
      parts.push(`error="${code}"`);
      parts.push(`error_description="${code === 'invalid_dpop_proof' ? 'Invalid DPoP proof' : 'Invalid DPoP-bound access token'}"`);
    }
    parts.push(`algs="${this.algs()}"`);
    parts.push(`resource_metadata="${quoteChallengeParam(this.protectedResourceMetadataUrl)}"`);
    return parts.join(', ');
  }

  private algs(): string {
    return this.settings.allowedAlgorithms.join(' ');
  }

  private classify(error: unknown): VerifyResult {
    if (error instanceof TokenMissing) {
      // extractBearerToken: empty token, extra fields, malformed header.
      return this.fail(401, 'invalid_auth_format', this.challenge('invalid_auth_format'), 'malformed Authorization header');
    }

    if (error instanceof AuthplaneError) {
      const status = httpStatus(error);
      if (status === 401 && isUnreachableIntrospection(error)) {
        // The authorization server could not be asked, so the token is neither
        // proven good nor proven revoked. Refusing is right; calling it
        // `invalid_token` is not — that tells every client to discard a
        // perfectly good token and re-run consent, turning a brief outage into
        // a stampede of authorization flows. Answer 503 as the JWKS path does.
        logger.error('Token verification unavailable: revocation check could not be performed', {
          error: error.message,
        });
        return this.fail(503, 'as_unavailable', this.challenge('invalid_token'), 'introspection_unavailable');
      }
      if (status === 503) {
        // Authorization server unreachable (JWKS/metadata). Fail closed and say so.
        logger.error('Token verification unavailable: authorization server unreachable', { error: error.message });
        return this.fail(503, 'as_unavailable', this.challenge('invalid_token'), error.name);
      }
      // 401 for every credential problem; 500-class runtime errors are also
      // refused as invalid_token — the token is not proven valid either way.
      // A DPoP failure answers with the DPoP scheme, except DPoPNotSupported:
      // the client sent a DPoP signal to a resource that only takes Bearer.
      const dpopScheme = error instanceof DPoPError && !(error instanceof DPoPNotSupported);
      const challenge = dpopScheme
        ? this.dpopChallenge(error instanceof MultipleDPoPProofs ? 'invalid_dpop_proof' : 'invalid_token')
        : this.challenge('invalid_token');
      const detail = error instanceof DPoPError ? `dpop:${error.name}` : error.name;
      return this.fail(401, 'invalid_token', challenge, detail);
    }

    logger.error('Unexpected error during token verification', {
      error: error instanceof Error ? error.message : String(error),
    });
    return this.fail(401, 'invalid_token', this.challenge('invalid_token'), 'verifier_error');
  }
}

/**
 * Distinguish "the authorization server says this token is revoked" from "the
 * authorization server could not be reached to ask".
 *
 * The SDK collapses both into `TokenRevoked` and `httpStatus()` maps that to
 * 401 (`@authplane/sdk/core`: `resource.js` throws
 * `TokenRevoked("… rejected: revocation check failed: …")` for the failure and
 * `TokenRevoked("… has been revoked")` for the real thing). No field, cause or
 * subclass separates them, so the message is the only signal — see NOTES.md
 * A10, which asks for a distinct error type upstream.
 *
 * Matching a dependency's message text is fragile, deliberately so in a safe
 * direction: if the SDK rewords it, this stops matching and the request is
 * refused as `invalid_token` again — the behaviour before this check. It never
 * fails open.
 */
function isUnreachableIntrospection(error: AuthplaneError): boolean {
  return error instanceof TokenRevoked && /revocation check failed/i.test(error.message);
}

function inboundDPoPOptions(settings: OAuthSettings): InboundDPoPOptions | undefined {
  if (settings.dpop === 'off') return undefined;
  return {
    required: settings.dpop === 'required',
    allowedProofAlgorithms: settings.allowedAlgorithms as DPoPAlgorithm[],
  };
}

/**
 * Discover the authorization server, prime its keys and return a verifier.
 * Throws AuthStartupError with an actionable message when the AS cannot be
 * reached or the settings are rejected by the SDK.
 */
export async function createAuthplaneVerifier(settings: OAuthSettings): Promise<TokenVerifier> {
  const credentials = settings.clientId && settings.clientSecret
    ? { clientId: settings.clientId, clientSecret: settings.clientSecret }
    : undefined;

  let client: AuthplaneClient;
  try {
    client = await AuthplaneClient.create({
      issuer: settings.issuer,
      devMode: settings.devMode,
      auth: credentials,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new AuthStartupError(
      `Could not initialise the authorization server client for ${settings.issuer}: ${message}. ` +
      'Check AUTHPLANE_ISSUER, that the server is reachable, and AUTHPLANE_DEV_MODE for http:// issuers.'
    );
  }

  const options: AuthplaneResourceOptions = {
    resource: settings.resource,
    scopes: settings.scopes,
    allowedAlgorithms: settings.allowedAlgorithms,
    clockSkewSeconds: settings.clockSkewSeconds,
    devMode: settings.devMode,
    asCredentials: credentials,
    revocationChecker: settings.revocationCheck ? IntrospectionRevocation.get() : undefined,
    // Fail closed: an unreachable introspection endpoint rejects the token.
    failClosed: true,
    inboundDPoP: inboundDPoPOptions(settings),
  };

  let resourceServer: AuthplaneResource;
  try {
    resourceServer = client.resource(options);
  } catch (error) {
    await client.close().catch(() => undefined);
    const message = error instanceof Error ? error.message : String(error);
    throw new AuthStartupError(`Invalid resource-server settings: ${message}`);
  }

  const verifier = new AuthplaneVerifier(client, resourceServer, settings);
  logger.info('OAuth resource server ready', {
    issuer: settings.issuer,
    resource: settings.resource,
    prm: verifier.protectedResourceMetadataUrl,
    scopes: settings.scopes,
    dpop: settings.dpop,
    revocationCheck: settings.revocationCheck,
  });
  return verifier;
}
