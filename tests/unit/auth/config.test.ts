import { describe, it, expect } from 'vitest';
import {
  parseAuthMode,
  loadOAuthSettings,
  canonicalizeResource,
  AuthConfigError,
} from '../../../src/auth/config';
import { ALL_SCOPES } from '../../../src/auth/scopes';
import type { Env } from '../../../src/auth/types';

const VALID: Env = {
  AUTHPLANE_ISSUER: 'https://auth.example.com',
  BASE_URL: 'https://mcp.example.com',
};

describe('parseAuthMode', () => {
  it('defaults to token when unset or blank', () => {
    expect(parseAuthMode({})).toBe('token');
    expect(parseAuthMode({ AUTH_MODE: '' })).toBe('token');
    expect(parseAuthMode({ AUTH_MODE: '   ' })).toBe('token');
  });

  it('accepts token and oauth, case-insensitively', () => {
    expect(parseAuthMode({ AUTH_MODE: 'token' })).toBe('token');
    expect(parseAuthMode({ AUTH_MODE: 'oauth' })).toBe('oauth');
    expect(parseAuthMode({ AUTH_MODE: ' OAuth ' })).toBe('oauth');
  });

  it('refuses anything else and names the variable (B6)', () => {
    expect(() => parseAuthMode({ AUTH_MODE: 'oauht' })).toThrow(AuthConfigError);
    expect(() => parseAuthMode({ AUTH_MODE: 'oauht' })).toThrow(/AUTH_MODE/);
    expect(() => parseAuthMode({ AUTH_MODE: 'both' })).toThrow(/AUTH_MODE/);
    expect(() => parseAuthMode({ AUTH_MODE: 'none' })).toThrow(/AUTH_MODE/);
  });
});

describe('canonicalizeResource', () => {
  it('lowercases scheme and host and strips trailing slashes on non-root paths', () => {
    expect(canonicalizeResource('HTTPS://MCP.Example.com/mcp/', 'X')).toBe('https://mcp.example.com/mcp');
    expect(canonicalizeResource('https://mcp.example.com/mcp///', 'X')).toBe('https://mcp.example.com/mcp');
  });

  it('keeps the root form with its slash', () => {
    expect(canonicalizeResource('https://mcp.example.com', 'X')).toBe('https://mcp.example.com/');
    expect(canonicalizeResource('https://mcp.example.com/', 'X')).toBe('https://mcp.example.com/');
  });

  it('drops default ports and keeps explicit ones', () => {
    expect(canonicalizeResource('https://mcp.example.com:443/mcp', 'X')).toBe('https://mcp.example.com/mcp');
    expect(canonicalizeResource('http://localhost:3000/mcp', 'X')).toBe('http://localhost:3000/mcp');
  });

  it('rejects relative URLs, non-http schemes, query strings and fragments', () => {
    expect(() => canonicalizeResource('/mcp', 'AUTHPLANE_RESOURCE')).toThrow(/AUTHPLANE_RESOURCE/);
    expect(() => canonicalizeResource('ftp://x/mcp', 'AUTHPLANE_RESOURCE')).toThrow(/http or https/);
    expect(() => canonicalizeResource('https://x/mcp?a=1', 'AUTHPLANE_RESOURCE')).toThrow(/query/);
    expect(() => canonicalizeResource('https://x/mcp#frag', 'AUTHPLANE_RESOURCE')).toThrow(/fragment/);
  });
});

describe('loadOAuthSettings', () => {
  it('produces sensible defaults from a minimal environment', () => {
    const s = loadOAuthSettings(VALID);
    expect(s.issuer).toBe('https://auth.example.com');
    expect(loadOAuthSettings({ ...VALID, AUTHPLANE_ISSUER: 'https://auth.example.com/' }).issuer).toBe('https://auth.example.com');
    expect(loadOAuthSettings({ ...VALID, AUTHPLANE_ISSUER: 'https://auth.example.com/tenant/' }).issuer).toBe('https://auth.example.com/tenant');
    expect(s.resource).toBe('https://mcp.example.com/mcp');
    expect(s.scopes).toEqual([...ALL_SCOPES]);
    expect(s.allowedAlgorithms).toEqual(['ES256', 'RS256']);
    expect(s.clockSkewSeconds).toBe(30);
    expect(s.realm).toBe('n8n-mcp');
    expect(s.devMode).toBe(false);
    expect(s.enforceScopes).toBe(true);
    expect(s.dpop).toBe('off');
    expect(s.revocationCheck).toBe(false);
    expect(s.bindSession).toBe(true);
    expect(s.audit).toBe(true);
    expect(s.auditFile).toBeUndefined();
    expect(s.clientId).toBeUndefined();
    expect(s.warnings).toEqual([]);
  });

  it('requires the issuer', () => {
    expect(() => loadOAuthSettings({ BASE_URL: 'https://x' })).toThrow(/AUTHPLANE_ISSUER/);
  });

  it('derives the resource from BASE_URL or PUBLIC_URL, or takes AUTHPLANE_RESOURCE verbatim', () => {
    expect(loadOAuthSettings({ ...VALID, BASE_URL: undefined, PUBLIC_URL: 'https://pub.example.com/' }).resource)
      .toBe('https://pub.example.com/mcp');
    expect(loadOAuthSettings({ ...VALID, AUTHPLANE_RESOURCE: 'https://other.example.com/' }).resource)
      .toBe('https://other.example.com/');
  });

  it('never derives the resource from request headers: without BASE_URL/PUBLIC_URL/AUTHPLANE_RESOURCE it is fatal', () => {
    expect(() => loadOAuthSettings({ AUTHPLANE_ISSUER: 'https://auth.example.com' })).toThrow(/AUTHPLANE_RESOURCE/);
  });

  it('refuses http:// issuer or resource unless AUTHPLANE_DEV_MODE=true (F-series)', () => {
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_ISSUER: 'http://localhost:9000' })).toThrow(/AUTHPLANE_DEV_MODE/);
    expect(() => loadOAuthSettings({ ...VALID, BASE_URL: 'http://localhost:3000' })).toThrow(/AUTHPLANE_DEV_MODE/);
    const s = loadOAuthSettings({
      AUTHPLANE_ISSUER: 'http://localhost:9000',
      BASE_URL: 'http://localhost:3000',
      AUTHPLANE_DEV_MODE: 'true',
    });
    expect(s.devMode).toBe(true);
    expect(s.resource).toBe('http://localhost:3000/mcp');
  });

  it('parses scopes and algorithms as comma-separated lists', () => {
    const s = loadOAuthSettings({
      ...VALID,
      AUTHPLANE_SCOPES: ' n8n:docs, n8n:workflows:read ',
      AUTHPLANE_ALLOWED_ALGORITHMS: 'es256',
    });
    expect(s.scopes).toEqual(['n8n:docs', 'n8n:workflows:read']);
    expect(s.allowedAlgorithms).toEqual(['ES256']);
  });

  it('refuses none and HMAC algorithms', () => {
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_ALLOWED_ALGORITHMS: 'none' })).toThrow(/AUTHPLANE_ALLOWED_ALGORITHMS/);
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_ALLOWED_ALGORITHMS: 'RS256,HS256' })).toThrow(/HS256/);
  });

  it('bounds the clock skew', () => {
    expect(loadOAuthSettings({ ...VALID, AUTHPLANE_CLOCK_SKEW_SECONDS: '0' }).clockSkewSeconds).toBe(0);
    expect(loadOAuthSettings({ ...VALID, AUTHPLANE_CLOCK_SKEW_SECONDS: '120' }).clockSkewSeconds).toBe(120);
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_CLOCK_SKEW_SECONDS: '-1' })).toThrow(/AUTHPLANE_CLOCK_SKEW_SECONDS/);
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_CLOCK_SKEW_SECONDS: '9999' })).toThrow(/AUTHPLANE_CLOCK_SKEW_SECONDS/);
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_CLOCK_SKEW_SECONDS: 'soon' })).toThrow(/AUTHPLANE_CLOCK_SKEW_SECONDS/);
  });

  it('requires client id and secret together', () => {
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_CLIENT_ID: 'c' })).toThrow(/together/);
    expect(() => loadOAuthSettings({ ...VALID, AUTHPLANE_CLIENT_SECRET: 's' })).toThrow(/together/);
    const s = loadOAuthSettings({ ...VALID, AUTHPLANE_CLIENT_ID: 'c', AUTHPLANE_CLIENT_SECRET: 's' });
    expect(s.clientId).toBe('c');
    expect(s.clientSecret).toBe('s');
  });

  it('revocation checking requires credentials (fail closed at startup)', () => {
    expect(() => loadOAuthSettings({ ...VALID, MCP_AUTH_REVOCATION_CHECK: 'true' })).toThrow(/AUTHPLANE_CLIENT_ID/);
    const s = loadOAuthSettings({
      ...VALID,
      MCP_AUTH_REVOCATION_CHECK: 'true',
      AUTHPLANE_CLIENT_ID: 'c',
      AUTHPLANE_CLIENT_SECRET: 's',
    });
    expect(s.revocationCheck).toBe(true);
  });

  it('validates booleans and enums instead of coercing', () => {
    expect(() => loadOAuthSettings({ ...VALID, MCP_AUTH_BIND_SESSION: 'maybe' })).toThrow(/MCP_AUTH_BIND_SESSION/);
    expect(() => loadOAuthSettings({ ...VALID, MCP_AUTH_DPOP: 'yes' })).toThrow(/MCP_AUTH_DPOP/);
    expect(loadOAuthSettings({ ...VALID, MCP_AUTH_DPOP: 'Optional' }).dpop).toBe('optional');
    expect(loadOAuthSettings({ ...VALID, MCP_AUTH_AUDIT: '0' }).audit).toBe(false);
  });

  it('warns when DPoP is required or scope enforcement is off', () => {
    expect(loadOAuthSettings({ ...VALID, MCP_AUTH_DPOP: 'required' }).warnings.join('\n')).toMatch(/MCP_AUTH_DPOP=required/);
    expect(loadOAuthSettings({ ...VALID, MCP_AUTH_ENFORCE_SCOPES: 'false' }).warnings.join('\n')).toMatch(/MCP_AUTH_ENFORCE_SCOPES=false/);
  });

  it('reads the audit file and realm', () => {
    const s = loadOAuthSettings({ ...VALID, MCP_AUTH_AUDIT_FILE: ' /var/log/n8n-mcp-auth.log ', AUTHPLANE_REALM: 'prod' });
    expect(s.auditFile).toBe('/var/log/n8n-mcp-auth.log');
    expect(s.realm).toBe('prod');
  });
});
