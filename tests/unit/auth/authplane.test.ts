/**
 * AuthPlane adapter (src/auth/authplane.ts) against a mocked AuthplaneClient.
 * The SDK's pure helpers (error classes, challenge builder, header parsing)
 * are the real ones; only the network-facing client is replaced.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const logger = vi.hoisted(() => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() }));
vi.mock('../../../src/utils/logger', () => ({ logger }));

const sdk = vi.hoisted(() => ({
  resource: {
    verify: vi.fn(),
    prmResponse: vi.fn(() => ({
      resource: 'https://mcp.example.com/mcp',
      authorization_servers: ['https://auth.example.com/'],
      bearer_methods_supported: ['header'],
      resource_signing_alg_values_supported: ['ES256', 'RS256'],
      scopes_supported: ['n8n:docs'],
    })),
    prmDocumentUrl: vi.fn(() => 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp'),
    close: vi.fn(async () => undefined),
  },
  client: {
    resource: vi.fn(),
    close: vi.fn(async () => undefined),
  },
  create: vi.fn(),
}));

vi.mock('@authplane/mcp', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@authplane/mcp')>();
  return {
    ...actual,
    AuthplaneClient: { create: sdk.create },
  };
});

import {
  TokenExpired,
  InvalidSignature,
  JWKSFetchError,
  MetadataFetchError,
  InvalidDPoPProof,
  DPoPNotSupported,
  VerifierRuntimeError,
  IntrospectionRevocation,
  TokenRevoked,
} from '@authplane/sdk/core';
import { createAuthplaneVerifier, AuthStartupError } from '../../../src/auth/authplane';
import { loadOAuthSettings, type OAuthSettings } from '../../../src/auth/config';
import type { Env } from '../../../src/auth/types';

const PRM = 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp';

function settings(overrides: Env = {}): OAuthSettings {
  return loadOAuthSettings({
    AUTHPLANE_ISSUER: 'https://auth.example.com',
    BASE_URL: 'https://mcp.example.com',
    ...overrides,
  });
}

const claims = (extra: Record<string, unknown> = {}) => ({
  sub: 'alice',
  clientId: 'client-1',
  scopes: ['n8n:docs', 'n8n:workflows:read'],
  jti: 'jti-1',
  issuer: 'https://auth.example.com/',
  expiresAt: 1_900_000_000,
  dpopProof: undefined,
  ...extra,
});

beforeEach(() => {
  vi.clearAllMocks();
  sdk.create.mockResolvedValue(sdk.client);
  sdk.client.resource.mockReturnValue(sdk.resource);
});

describe('createAuthplaneVerifier', () => {
  it('builds the client and the resource from the settings, failing closed on revocation', async () => {
    const verifier = await createAuthplaneVerifier(settings({
      AUTHPLANE_CLIENT_ID: 'rs',
      AUTHPLANE_CLIENT_SECRET: 'secret',
      MCP_AUTH_REVOCATION_CHECK: 'true',
      MCP_AUTH_DPOP: 'optional',
    }));

    expect(sdk.create).toHaveBeenCalledWith({
      issuer: 'https://auth.example.com',
      devMode: false,
      auth: { clientId: 'rs', clientSecret: 'secret' },
    });
    const options = sdk.client.resource.mock.calls[0][0];
    expect(options).toMatchObject({
      resource: 'https://mcp.example.com/mcp',
      allowedAlgorithms: ['ES256', 'RS256'],
      clockSkewSeconds: 30,
      failClosed: true,
      asCredentials: { clientId: 'rs', clientSecret: 'secret' },
      inboundDPoP: { required: false, allowedProofAlgorithms: ['ES256', 'RS256'] },
    });
    expect(options.revocationChecker).toBe(IntrospectionRevocation.get());

    expect(verifier.resource).toBe('https://mcp.example.com/mcp');
    expect(verifier.protectedResourceMetadataPath).toBe('/.well-known/oauth-protected-resource/mcp');
    expect(verifier.protectedResourceMetadataUrl).toBe(PRM);
    expect(verifier.protectedResourceMetadata()).toMatchObject({ authorization_servers: ['https://auth.example.com/'] });
  });

  it('leaves revocation and DPoP off by default', async () => {
    await createAuthplaneVerifier(settings());
    const options = sdk.client.resource.mock.calls[0][0];
    expect(options.revocationChecker).toBeUndefined();
    expect(options.inboundDPoP).toBeUndefined();
    expect(options.asCredentials).toBeUndefined();
  });

  it('DPoP required is forwarded', async () => {
    await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'required' }));
    expect(sdk.client.resource.mock.calls[0][0].inboundDPoP).toMatchObject({ required: true });
  });

  it('turns a discovery failure into an actionable startup error (F1)', async () => {
    sdk.create.mockRejectedValue(new MetadataFetchError('connect ECONNREFUSED 127.0.0.1:9000'));
    await expect(createAuthplaneVerifier(settings())).rejects.toThrow(AuthStartupError);
    await expect(createAuthplaneVerifier(settings())).rejects.toThrow(/https:\/\/auth\.example\.com.*ECONNREFUSED.*AUTHPLANE_ISSUER/s);
  });

  it('turns a rejected resource configuration into a startup error and closes the client', async () => {
    sdk.client.resource.mockImplementation(() => { throw new Error('Dangerous algorithm'); });
    await expect(createAuthplaneVerifier(settings())).rejects.toThrow(/Dangerous algorithm/);
    expect(sdk.client.close).toHaveBeenCalled();
  });

  it('close() releases the resource and the client', async () => {
    const verifier = await createAuthplaneVerifier(settings());
    await verifier.close();
    expect(sdk.resource.close).toHaveBeenCalled();
    expect(sdk.client.close).toHaveBeenCalled();
  });
});

describe('verify()', () => {
  const base = { method: 'POST', pathAndQuery: '/mcp' };

  it('maps verified claims onto an identity (Bearer)', async () => {
    sdk.resource.verify.mockResolvedValue(claims());
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer abc.def.ghi' });
    expect(result).toEqual({
      ok: true,
      token: 'abc.def.ghi',
      identity: {
        sub: 'alice',
        clientId: 'client-1',
        scopes: ['n8n:docs', 'n8n:workflows:read'],
        jti: 'jti-1',
        issuer: 'https://auth.example.com/',
        expiresAt: 1_900_000_000,
        scheme: 'Bearer',
        dpopJkt: undefined,
      },
    });
    expect(sdk.resource.verify).toHaveBeenCalledWith('abc.def.ghi', { dpopRequest: undefined });
  });

  it('accepts the scheme case-insensitively', async () => {
    sdk.resource.verify.mockResolvedValue(claims());
    const verifier = await createAuthplaneVerifier(settings());
    expect((await verifier.verify({ ...base, authorization: 'bearer abc' })).ok).toBe(true);
    expect((await verifier.verify({ ...base, authorization: 'BEARER abc' })).ok).toBe(true);
  });

  it('no header → 401, bare challenge with resource_metadata (R1)', async () => {
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base });
    expect(result).toMatchObject({ ok: false, status: 401, reason: 'no_auth_header' });
    expect((result as any).challenge).toBe(`Bearer realm="n8n-mcp", resource_metadata="${PRM}"`);
    expect(sdk.resource.verify).not.toHaveBeenCalled();
  });

  it('wrong scheme, empty token or extra fields → 401 invalid_request (R2, R3, R4)', async () => {
    const verifier = await createAuthplaneVerifier(settings());
    for (const authorization of ['Basic dXNlcjpwYXNz', 'Bearer', 'Bearer ', 'Bearer a b', 'Token x']) {
      const result = await verifier.verify({ ...base, authorization });
      expect(result, authorization).toMatchObject({ ok: false, status: 401, reason: 'invalid_auth_format' });
      expect((result as any).challenge, authorization).toContain('error="invalid_request"');
      expect((result as any).challenge, authorization).toContain(`resource_metadata="${PRM}"`);
    }
    expect(sdk.resource.verify).not.toHaveBeenCalled();
  });

  it('the DPoP scheme is refused while MCP_AUTH_DPOP=off', async () => {
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'DPoP abc' });
    expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_auth_format' });
    expect(sdk.resource.verify).not.toHaveBeenCalled();
  });

  it('an expired or badly signed token → 401 invalid_token with the repo challenge and resource_metadata (R5, R7)', async () => {
    const verifier = await createAuthplaneVerifier(settings());
    for (const error of [new TokenExpired('Token expired'), new InvalidSignature('bad sig')]) {
      sdk.resource.verify.mockRejectedValueOnce(error);
      const result = await verifier.verify({ ...base, authorization: 'Bearer x' });
      expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_token', detail: error.name });
      expect((result as any).challenge).toBe(
        `Bearer realm="n8n-mcp", error="invalid_token", error_description="Invalid bearer token", resource_metadata="${PRM}"`
      );
    }
  });

  it('neither the challenge nor the detail carries SDK internals or the token (R-series)', async () => {
    sdk.resource.verify.mockRejectedValue(new InvalidSignature('Failed to decode token header: TypeError: Invalid Token eyJsecret'));
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer eyJsecret' });
    expect((result as any).detail).not.toContain('eyJsecret');
    expect((result as any).challenge).not.toMatch(/TypeError|eyJsecret|decode/);
  });

  it('with MCP_AUTH_DPOP=optional every Bearer challenge also advertises DPoP (RFC 9449 §7.1)', async () => {
    sdk.resource.verify.mockRejectedValue(new TokenExpired('expired'));
    const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
    const none = await verifier.verify({ ...base });
    expect((none as any).challenge).toBe(`Bearer realm="n8n-mcp", resource_metadata="${PRM}", DPoP algs="ES256 RS256"`);
    const bad = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect((bad as any).challenge).toBe(
      `Bearer realm="n8n-mcp", error="invalid_token", error_description="Invalid bearer token", resource_metadata="${PRM}", DPoP algs="ES256 RS256"`
    );
  });

  it('with MCP_AUTH_DPOP=required only the DPoP challenge is sent (D4)', async () => {
    const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'required' }));
    const none = await verifier.verify({ ...base });
    expect((none as any).challenge).toBe(`DPoP realm="n8n-mcp", algs="ES256 RS256", resource_metadata="${PRM}"`);
    sdk.resource.verify.mockRejectedValue(new TokenExpired('expired'));
    const bad = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect((bad as any).challenge).toBe(
      `DPoP realm="n8n-mcp", error="invalid_token", error_description="Invalid DPoP-bound access token", algs="ES256 RS256", resource_metadata="${PRM}"`
    );
  });

  it('authorization server unreachable → 503, fail closed (F2)', async () => {
    sdk.resource.verify.mockRejectedValue(new JWKSFetchError('fetch failed'));
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect(result).toMatchObject({ ok: false, status: 503, reason: 'as_unavailable' });
    expect(logger.error).toHaveBeenCalled();
  });

  it('a genuinely revoked token → 401 invalid_token (F3)', async () => {
    sdk.resource.verify.mockRejectedValue(new TokenRevoked("Token 'j1' has been revoked"));
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_token', detail: 'TokenRevoked' });
  });

  it('an unreachable introspection endpoint → 503, not invalid_token (F4)', async () => {
    // The SDK reports both cases as TokenRevoked; only the message separates
    // them. Answering 401 here would tell every client to discard a valid
    // token and re-consent because the authorization server blinked.
    sdk.resource.verify.mockRejectedValue(
      new TokenRevoked("Token 'j1' rejected: revocation check failed: TypeError: fetch failed")
    );
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect(result).toMatchObject({
      ok: false,
      status: 503,
      reason: 'as_unavailable',
      detail: 'introspection_unavailable',
    });
    expect(logger.error).toHaveBeenCalled();
  });

  it('a runtime error inside the SDK is still a refusal, not an acceptance', async () => {
    sdk.resource.verify.mockRejectedValue(new VerifierRuntimeError('boom'));
    const verifier = await createAuthplaneVerifier(settings());
    expect(await verifier.verify({ ...base, authorization: 'Bearer x' })).toMatchObject({ ok: false, status: 401 });
  });

  it('an unexpected non-SDK error is a 401, logged, with the plain challenge', async () => {
    sdk.resource.verify.mockRejectedValue(new TypeError('unexpected'));
    const verifier = await createAuthplaneVerifier(settings());
    const result = await verifier.verify({ ...base, authorization: 'Bearer x' });
    expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_token', detail: 'verifier_error' });
    expect((result as any).challenge).toContain('error="invalid_token"');
    expect(logger.error).toHaveBeenCalled();
  });

  describe('DPoP (MCP_AUTH_DPOP=optional)', () => {
    it('forwards the proof with method and URL built from the configured resource origin, not the request (D2, D3)', async () => {
      sdk.resource.verify.mockResolvedValue(claims({ dpopProof: { jkt: 'thumb', jti: 'p1', iat: 1 } }));
      const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
      const result = await verifier.verify({
        method: 'POST',
        pathAndQuery: '/messages?sessionId=abc',
        authorization: 'DPoP tok',
        dpop: 'proof.jwt.here',
      });
      expect(result).toMatchObject({ ok: true, identity: { scheme: 'DPoP', dpopJkt: 'thumb' } });
      expect(sdk.resource.verify).toHaveBeenCalledWith('tok', {
        dpopRequest: {
          method: 'POST',
          url: 'https://mcp.example.com/messages?sessionId=abc',
          proofs: ['proof.jwt.here'],
        },
      });
    });

    it('without a proof header the token is verified as a plain bearer token', async () => {
      sdk.resource.verify.mockResolvedValue(claims());
      const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
      await verifier.verify({ ...base, authorization: 'Bearer tok' });
      expect(sdk.resource.verify).toHaveBeenCalledWith('tok', { dpopRequest: undefined });
    });

    it('two DPoP headers are refused before verification (RFC 9449 §4.3)', async () => {
      const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
      const result = await verifier.verify({ ...base, authorization: 'DPoP tok', dpop: ['a.b.c', 'd.e.f'] });
      expect(result).toMatchObject({ ok: false, status: 401, reason: 'invalid_token' });
      expect((result as any).challenge).toBe(
        `DPoP realm="n8n-mcp", error="invalid_dpop_proof", error_description="Invalid DPoP proof", algs="ES256 RS256", resource_metadata="${PRM}"`
      );
      expect(sdk.resource.verify).not.toHaveBeenCalled();
    });

    it('a DPoP verification failure answers with a DPoP challenge (D6)', async () => {
      sdk.resource.verify.mockRejectedValue(new InvalidDPoPProof('htu mismatch'));
      const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
      const result = await verifier.verify({ ...base, authorization: 'DPoP tok', dpop: 'p.r.f' });
      expect(result).toMatchObject({ ok: false, status: 401, detail: 'dpop:InvalidDPoPProof' });
      expect((result as any).challenge).toBe(
        `DPoP realm="n8n-mcp", error="invalid_token", error_description="Invalid DPoP-bound access token", algs="ES256 RS256", resource_metadata="${PRM}"`
      );
    });

    it('a DPoP signal against a resource without DPoP gets a Bearer challenge', async () => {
      sdk.resource.verify.mockRejectedValue(new DPoPNotSupported('not supported'));
      const verifier = await createAuthplaneVerifier(settings({ MCP_AUTH_DPOP: 'optional' }));
      const result = await verifier.verify({ ...base, authorization: 'Bearer tok', dpop: 'p.r.f' });
      expect((result as any).challenge).toMatch(/^Bearer /);
    });

    it('the proof header is ignored entirely while MCP_AUTH_DPOP=off (D8)', async () => {
      sdk.resource.verify.mockResolvedValue(claims());
      const verifier = await createAuthplaneVerifier(settings());
      await verifier.verify({ ...base, authorization: 'Bearer tok', dpop: 'p.r.f' });
      expect(sdk.resource.verify).toHaveBeenCalledWith('tok', { dpopRequest: undefined });
    });
  });
});
