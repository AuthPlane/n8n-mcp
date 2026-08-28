/**
 * Plumbing for tests that run against a real AuthPlane authorization server.
 *
 * Not a test file: vitest does not collect it. The hermetic suites under
 * tests/unit/auth prove the server's own logic against fakes; the suites built
 * on this harness mint genuine tokens and sign genuine DPoP proofs, so they
 * catch a claim read by the wrong name or an SDK default assumed wrongly.
 *
 * Configure with:
 *
 *   AUTHPLANE_TEST_ISSUER     public OAuth surface, e.g. http://localhost:9000
 *   AUTHPLANE_TEST_ADMIN_URL  admin API,            e.g. http://localhost:9101
 *   AUTHPLANE_TEST_ADMIN_KEY  AUTHPLANE_ADMIN_API_KEY of that server
 *   AUTHPLANE_TEST_RESOURCE   optional, default http://localhost:3000/mcp
 *
 * Everything skips when those are unset, so CI stays green without a server.
 * The authorization server needs AUTHPLANE_CLIENT_CREDENTIALS_ENABLED=true and
 * AUTHPLANE_DPOP_ENABLED=true; both grants are off by default.
 */
import { generateKeyPairSync } from 'crypto';
import { DPoPKeyMaterial, DPoPProvider } from '@authplane/mcp';

export const ISSUER = (process.env.AUTHPLANE_TEST_ISSUER ?? '').trim().replace(/\/+$/, '');
export const ADMIN_URL = (process.env.AUTHPLANE_TEST_ADMIN_URL ?? '').trim().replace(/\/+$/, '');
export const ADMIN_KEY = (process.env.AUTHPLANE_TEST_ADMIN_KEY ?? '').trim();
/** Resource identifier: registered at the AS, sent as `resource=`, carried in `aud`. */
export const RESOURCE = (process.env.AUTHPLANE_TEST_RESOURCE ?? 'http://localhost:3000/mcp').trim().replace(/\/+$/, '');
/** A second resource, to mint tokens with the wrong audience. */
export const DECOY_RESOURCE = 'http://localhost:9999/';

export const ALL_SCOPES = ['n8n:docs', 'n8n:workflows:read', 'n8n:workflows:write', 'n8n:executions', 'n8n:credentials'];

export const configured = Boolean(ISSUER && ADMIN_URL && ADMIN_KEY);

export function decodeSegment(token: string, index: number): Record<string, any> {
  const segment = token.split('.')[index];
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}
export const claimsOf = (token: string) => decodeSegment(token, 1);
export const headerOf = (token: string) => decodeSegment(token, 0);

export interface ClientCredentials {
  clientId: string;
  clientSecret: string;
}

/**
 * Thin wrapper over the authorization server's admin and token endpoints.
 * Clients are created with a random suffix and deleted on `cleanup()`.
 */
export class LiveAuthplane {
  private readonly runId = Math.random().toString(36).slice(2, 10);
  private readonly createdClients: string[] = [];
  private readonly adminHeaders = { Authorization: `Bearer ${ADMIN_KEY}` };

  private async admin(method: string, path: string, body?: unknown): Promise<Response> {
    const response = await fetch(`${ADMIN_URL}${path}`, {
      method,
      headers: { ...this.adminHeaders, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return response;
  }

  /** Register a resource with the exact URI, tolerating one that already exists. */
  async ensureResource(slug: string, uri: string, scopes: readonly string[]): Promise<void> {
    const list = await this.admin('GET', '/admin/resources');
    if (!list.ok) throw new Error(`list resources: ${list.status} ${await list.text()}`);
    const existing = (await list.json()) as Array<{ id: string; uri: string; scopes?: Array<{ name: string }> }>;
    const match = existing.find(r => r.uri === uri);
    if (match) {
      const have = new Set((match.scopes ?? []).map(s => s.name));
      const missing = scopes.filter(s => !have.has(s));
      if (missing.length === 0) return;
      const patch = await this.admin('PATCH', `/admin/resources/${match.id}`, {
        scopes: [...(match.scopes ?? []).map(s => ({ name: s.name, description: s.name })), ...missing.map(s => ({ name: s, description: s }))],
      });
      if (!patch.ok) throw new Error(`patch resource ${slug}: ${patch.status} ${await patch.text()}`);
      return;
    }
    const created = await this.admin('POST', '/admin/resources', {
      slug,
      display_name: slug,
      backend_kind: 'mint',
      uri,
      scopes: scopes.map(s => ({ name: s, description: s })),
    });
    if (!created.ok) throw new Error(`create resource ${slug}: ${created.status} ${await created.text()}`);
  }

  /** Create a client_credentials client allowed to request `scope`. */
  async newClient(name: string, scope: string): Promise<ClientCredentials> {
    const response = await this.admin('POST', '/admin/clients', {
      client_name: `${name}-${this.runId}`,
      grant_types: ['client_credentials'],
      token_endpoint_auth_method: 'client_secret_basic',
      scope,
    });
    if (!response.ok) throw new Error(`create client ${name}: ${response.status} ${await response.text()}`);
    const body = (await response.json()) as { client_id: string; client_secret: string };
    this.createdClients.push(body.client_id);
    return { clientId: body.client_id, clientSecret: body.client_secret };
  }

  /**
   * Mint an access token via client_credentials. With `dpop`, the token request
   * carries a proof and the token comes back bound to that key (`cnf.jkt`).
   */
  async mint(credentials: ClientCredentials, scope: string, resource: string = RESOURCE, dpop?: DPoPProvider): Promise<string> {
    const url = `${ISSUER}/oauth/token`;
    const form = new URLSearchParams({ grant_type: 'client_credentials', scope, resource });
    const basic = Buffer.from(`${credentials.clientId}:${credentials.clientSecret}`).toString('base64');

    const post = async (extra: Record<string, string>) =>
      fetch(url, {
        method: 'POST',
        headers: { Authorization: `Basic ${basic}`, 'content-type': 'application/x-www-form-urlencoded', ...extra },
        body: form,
      });

    if (!dpop) {
      const response = await post({});
      if (!response.ok) throw new Error(`token request failed: ${response.status} ${await response.text()}`);
      return ((await response.json()) as { access_token: string }).access_token;
    }

    // RFC 9449 §8: the AS may demand a nonce at any time; note it and retry.
    const attempts: number[] = [];
    let last: Response | undefined;
    for (let i = 0; i < 3; i++) {
      last = await post(await dpop.buildHeadersAsync('POST', url));
      attempts.push(last.status);
      if (last.ok) return ((await last.json()) as { access_token: string }).access_token;
      const nonce = last.headers.get('DPoP-Nonce');
      if (!nonce) break;
      dpop.noteNonce(url, nonce);
    }
    throw new Error(`DPoP token request failed after ${attempts.length} attempt(s) ${attempts}: ${last?.status} ${await last?.text()}`);
  }

  async revoke(jti: string): Promise<void> {
    const response = await this.admin('DELETE', `/admin/tokens/${jti}`);
    if (!response.ok) throw new Error(`revoke failed: ${response.status} ${await response.text()}`);
  }

  /** Rotate the signing key through the HTTP admin API and return the new kid. */
  async rotateKeys(): Promise<string> {
    const response = await this.admin('POST', '/admin/keys/rotate');
    if (!response.ok) throw new Error(`rotate failed: ${response.status} ${await response.text()}`);
    return ((await response.json()) as { kid: string }).kid;
  }

  /** Delete the clients this run created. `force` also revokes their tokens. */
  async cleanup(): Promise<void> {
    for (const clientId of this.createdClients) {
      try {
        await this.admin('DELETE', `/admin/clients/${clientId}?force=true`);
      } catch {
        // best effort
      }
    }
    this.createdClients.length = 0;
  }
}

/** A client-side DPoP signer built with the SDK's own helpers. */
export async function newDpopProvider(): Promise<DPoPProvider> {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyMaterial = await DPoPKeyMaterial.fromPem(pem, { algorithm: 'ES256' });
  return new DPoPProvider({ keyMaterial });
}

/** Tamper with the payload of a JWT without touching its signature. */
export function tamperPayload(token: string, patch: Record<string, unknown>): string {
  const [h, p, s] = token.split('.');
  const payload = { ...JSON.parse(Buffer.from(p, 'base64url').toString('utf8')), ...patch };
  return `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`;
}

/** Environment for the server under test, pinned — never inherited from .env. */
export function serverEnv(overrides: Record<string, string> = {}): Record<string, string> {
  return {
    AUTH_MODE: 'oauth',
    AUTHPLANE_ISSUER: ISSUER,
    AUTHPLANE_RESOURCE: RESOURCE,
    AUTHPLANE_DEV_MODE: 'true',
    MCP_MODE: 'http',
    // Unreachable n8n API, pinned so the n8n_* management tools are advertised
    // and the scope gate can be exercised on them. Calls that reach the n8n
    // client fail with a connection error — a tool error, not a scope error,
    // which is exactly what those assertions distinguish.
    N8N_API_URL: 'http://127.0.0.1:9',
    N8N_API_KEY: 'e2e-not-a-real-key',
    ...overrides,
  };
}
