/**
 * The AuthPlane adapter against a real authorization server.
 *
 * Skips unless AUTHPLANE_TEST_ISSUER, AUTHPLANE_TEST_ADMIN_URL and
 * AUTHPLANE_TEST_ADMIN_KEY are set (see harness.ts). Mints genuine tokens and
 * signs genuine DPoP proofs, so it exercises the claims the SDK actually
 * returns and the defaults it actually applies.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import {
  configured, ISSUER, RESOURCE, DECOY_RESOURCE, ALL_SCOPES,
  LiveAuthplane, claimsOf, headerOf, newDpopProvider, tamperPayload, type ClientCredentials,
} from './harness';
import { createAuthplaneVerifier } from '../../../src/auth/authplane';
import { loadOAuthSettings } from '../../../src/auth/config';
import type { TokenVerifier, Env } from '../../../src/auth/types';

const settings = (overrides: Env = {}) =>
  loadOAuthSettings({
    AUTHPLANE_ISSUER: ISSUER,
    AUTHPLANE_RESOURCE: RESOURCE,
    AUTHPLANE_DEV_MODE: 'true',
    ...overrides,
  });

const POST_MCP = { method: 'POST', pathAndQuery: '/mcp' };
const bearer = (token: string) => ({ ...POST_MCP, authorization: `Bearer ${token}` });

describe.skipIf(!configured)('live AuthPlane', () => {
  const as = new LiveAuthplane();
  let readClient: ClientCredentials;
  let writeClient: ClientCredentials;
  let decoyClient: ClientCredentials;
  let rsClient: ClientCredentials;
  const verifiers: TokenVerifier[] = [];

  async function verifier(overrides: Env = {}): Promise<TokenVerifier> {
    const v = await createAuthplaneVerifier(settings(overrides));
    verifiers.push(v);
    return v;
  }

  beforeAll(async () => {
    await as.ensureResource('n8n-mcp', RESOURCE, ALL_SCOPES);
    await as.ensureResource('decoy', DECOY_RESOURCE, ['decoy:all']);
    readClient = await as.newClient('n8n-read', 'n8n:docs n8n:workflows:read');
    writeClient = await as.newClient('n8n-write', ALL_SCOPES.join(' '));
    decoyClient = await as.newClient('n8n-decoy', 'decoy:all');
    // The resource server's own credentials, used for introspection.
    rsClient = await as.newClient('n8n-rs', 'n8n:docs');
  }, 60_000);

  afterAll(async () => {
    for (const v of verifiers) await v.close().catch(() => undefined);
    await as.cleanup();
  });

  describe('identity', () => {
    it('maps real claims onto the identity (sub, client, scopes, jti, issuer, expiry)', async () => {
      const v = await verifier();
      const token = await as.mint(readClient, 'n8n:docs n8n:workflows:read');
      const claims = claimsOf(token);
      const result = await v.verify(bearer(token));
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.identity).toEqual({
        sub: claims.sub,
        clientId: readClient.clientId,
        scopes: expect.arrayContaining(['n8n:docs', 'n8n:workflows:read']),
        jti: claims.jti,
        issuer: claims.iss,
        expiresAt: claims.exp,
        scheme: 'Bearer',
        dpopJkt: undefined,
      });
      expect(result.identity.scopes).toHaveLength(2);
      expect(result.token).toBe(token);
    });

    it('a client_credentials token has the client as subject', async () => {
      const v = await verifier();
      const token = await as.mint(writeClient, 'n8n:workflows:write');
      const result = await v.verify(bearer(token));
      expect(result.ok && result.identity.sub).toBe(writeClient.clientId);
    });

    it('the resource URI may be configured with a trailing slash', async () => {
      const v = await verifier({ AUTHPLANE_RESOURCE: `${RESOURCE}/` });
      expect(v.resource).toBe(RESOURCE);
      const token = await as.mint(readClient, 'n8n:docs');
      expect((await v.verify(bearer(token))).ok).toBe(true);
    });
  });

  describe('rejections', () => {
    it('a token for another resource is refused (wrong audience)', async () => {
      const v = await verifier();
      const token = await as.mint(decoyClient, 'decoy:all', DECOY_RESOURCE);
      expect(claimsOf(token).aud).toContain(DECOY_RESOURCE);
      const result = await v.verify(bearer(token));
      expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_token' });
      expect((result as any).challenge).toContain('error="invalid_token"');
      expect((result as any).challenge).toContain(`resource_metadata="${v.protectedResourceMetadataUrl}"`);
    });

    it('a payload edited after signing is refused (scope elevation attempt)', async () => {
      const v = await verifier();
      const token = await as.mint(readClient, 'n8n:docs');
      const forged = tamperPayload(token, { scope: ALL_SCOPES.join(' ') });
      const result = await v.verify(bearer(forged));
      expect(result).toMatchObject({ ok: false, status: 401 });
    });

    it('a token signed with an algorithm outside the allowlist is refused', async () => {
      const token = await as.mint(readClient, 'n8n:docs');
      const alg = headerOf(token).alg as string;
      const other = alg === 'ES256' ? 'RS256' : 'ES256';
      const v = await verifier({ AUTHPLANE_ALLOWED_ALGORITHMS: other });
      const result = await v.verify(bearer(token));
      expect(result).toMatchObject({ ok: false, status: 401 });
    });

    it('the same token is accepted once the algorithm is allowed', async () => {
      const token = await as.mint(readClient, 'n8n:docs');
      const v = await verifier({ AUTHPLANE_ALLOWED_ALGORITHMS: headerOf(token).alg });
      expect((await v.verify(bearer(token))).ok).toBe(true);
    });
  });

  describe('DPoP', () => {
    it('a DPoP-bound token with a valid proof is accepted and reported as DPoP', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'optional' });
      const dpop = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, dpop);
      expect(claimsOf(token).cnf?.jkt).toBeTruthy();

      const headers = await dpop.buildHeadersAsync('POST', `${RESOURCE}`, { accessToken: token });
      const proof = headers.DPoP ?? headers.dpop;
      const result = await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: proof });
      expect(result.ok, JSON.stringify(result)).toBe(true);
      if (!result.ok) return;
      expect(result.identity.scheme).toBe('DPoP');
      expect(result.identity.dpopJkt).toBe(claimsOf(token).cnf.jkt);
    });

    it('replaying a proof is refused', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'optional' });
      const dpop = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, dpop);
      const proof = (await dpop.buildHeadersAsync('POST', RESOURCE, { accessToken: token })).DPoP;
      expect((await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: proof })).ok).toBe(true);
      const replay = await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: proof });
      expect(replay).toMatchObject({ ok: false, status: 401, detail: 'dpop:DPoPReplayDetected' });
      expect((replay as any).challenge).toMatch(/^DPoP /);
    });

    it('a proof for another URL or method is refused', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'optional' });
      const dpop = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, dpop);
      const wrongUrl = (await dpop.buildHeadersAsync('POST', 'http://localhost:3000/sse', { accessToken: token })).DPoP;
      expect(await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: wrongUrl })).toMatchObject({ ok: false, status: 401 });
      const wrongMethod = (await dpop.buildHeadersAsync('GET', RESOURCE, { accessToken: token })).DPoP;
      expect(await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: wrongMethod })).toMatchObject({ ok: false, status: 401 });
    });

    it('a proof signed by a key other than the bound one is refused', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'optional' });
      const bound = await newDpopProvider();
      const other = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, bound);
      const proof = (await other.buildHeadersAsync('POST', RESOURCE, { accessToken: token })).DPoP;
      expect(await v.verify({ ...POST_MCP, authorization: `DPoP ${token}`, dpop: proof })).toMatchObject({ ok: false, status: 401 });
    });

    it('a DPoP-bound token presented without a proof is refused', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'optional' });
      const dpop = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, dpop);
      expect(await v.verify(bearer(token))).toMatchObject({ ok: false, status: 401 });
    });

    it('MCP_AUTH_DPOP=required refuses bearer-only tokens and answers with a DPoP challenge', async () => {
      const v = await verifier({ MCP_AUTH_DPOP: 'required' });
      const token = await as.mint(readClient, 'n8n:docs');
      const result = await v.verify(bearer(token));
      expect(result).toMatchObject({ ok: false, status: 401 });
      expect((result as any).challenge).toMatch(/^DPoP realm="n8n-mcp", error="invalid_token"/);
      expect((result as any).challenge).toContain('algs="ES256 RS256"');
    });

    it('MCP_AUTH_DPOP=off refuses any DPoP signal', async () => {
      const v = await verifier();
      const dpop = await newDpopProvider();
      const token = await as.mint(readClient, 'n8n:docs', RESOURCE, dpop);
      const proof = (await dpop.buildHeadersAsync('POST', RESOURCE, { accessToken: token })).DPoP;
      const result = await v.verify({ ...POST_MCP, authorization: `Bearer ${token}`, dpop: proof });
      expect(result).toMatchObject({ ok: false, status: 401 });
      expect((result as any).challenge).toMatch(/^Bearer /);
    });
  });

  describe('revocation (introspection)', () => {
    it('a revoked token is refused on the next request', async () => {
      const v = await verifier({
        MCP_AUTH_REVOCATION_CHECK: 'true',
        AUTHPLANE_CLIENT_ID: rsClient.clientId,
        AUTHPLANE_CLIENT_SECRET: rsClient.clientSecret,
      });
      const token = await as.mint(readClient, 'n8n:docs');
      expect((await v.verify(bearer(token))).ok).toBe(true);
      await as.revoke(claimsOf(token).jti);
      const after = await v.verify(bearer(token));
      expect(after).toMatchObject({ ok: false, status: 401, detail: 'TokenRevoked' });
    });

    it('fails closed when introspection cannot be performed', async () => {
      // Wrong resource-server secret: the introspection call is rejected by
      // the AS, which must reject the request rather than skip the check.
      const v = await verifier({
        MCP_AUTH_REVOCATION_CHECK: 'true',
        AUTHPLANE_CLIENT_ID: rsClient.clientId,
        AUTHPLANE_CLIENT_SECRET: 'not-the-secret',
      });
      const token = await as.mint(readClient, 'n8n:docs');
      const result = await v.verify(bearer(token));
      expect(result.ok).toBe(false);
      // The status matters as much as the refusal: the token was never
      // examined, so this is an outage (503, retry) and not a bad credential
      // (401, discard and re-consent). Asserting only `ok === false` here let
      // that distinction regress unnoticed — see NOTES.md A10.
      expect(result).toMatchObject({ status: 503, reason: 'as_unavailable' });
    });

    it('without the revocation check a revoked token stays valid until it expires (documented limit)', async () => {
      const v = await verifier();
      const token = await as.mint(readClient, 'n8n:docs');
      await as.revoke(claimsOf(token).jti);
      expect((await v.verify(bearer(token))).ok).toBe(true);
    });
  });

  describe('metadata and keys', () => {
    it('serves RFC 9728 metadata that points back at the issuer', async () => {
      const v = await verifier();
      expect(v.protectedResourceMetadataPath).toBe(`/.well-known/oauth-protected-resource${new URL(RESOURCE).pathname}`);
      expect(v.protectedResourceMetadata()).toMatchObject({
        resource: RESOURCE,
        authorization_servers: [ISSUER],
        bearer_methods_supported: ['header'],
        scopes_supported: ALL_SCOPES,
      });
      expect(v.protectedResourceMetadata()).not.toHaveProperty('dpop_signing_alg_values_supported');
    });

    it('advertises DPoP in the metadata when enabled', async () => {
      const optional = await verifier({ MCP_AUTH_DPOP: 'optional' });
      expect(optional.protectedResourceMetadata()).toMatchObject({
        dpop_signing_alg_values_supported: ['ES256', 'RS256'],
        dpop_bound_access_tokens_required: false,
      });
      const required = await verifier({ MCP_AUTH_DPOP: 'required' });
      expect(required.protectedResourceMetadata()).toMatchObject({ dpop_bound_access_tokens_required: true });
    });

    it('accepts tokens signed with a freshly rotated key without a restart', async () => {
      const v = await verifier();
      const before = await as.mint(readClient, 'n8n:docs');
      expect((await v.verify(bearer(before))).ok).toBe(true);

      const newKid = await as.rotateKeys();
      const after = await as.mint(readClient, 'n8n:docs');
      expect(headerOf(after).kid).toBe(newKid);
      expect(headerOf(after).kid).not.toBe(headerOf(before).kid);

      expect((await v.verify(bearer(after))).ok).toBe(true);
      // The previous key remains published; tokens it signed stay valid.
      expect((await v.verify(bearer(before))).ok).toBe(true);
    }, 30_000);
  });
});
