import { describe, it, expect } from 'vitest';
import { buildBearerChallenge } from '../../../src/utils/auth';

const PRM = 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp';

describe('buildBearerChallenge with resource_metadata (RFC 9728 §5.1)', () => {
  it('is unchanged when no options are given (token mode, #767 path)', () => {
    expect(buildBearerChallenge('no_auth_header')).toBe('Bearer realm="n8n-mcp"');
    expect(buildBearerChallenge('invalid_auth_format')).toBe(
      'Bearer realm="n8n-mcp", error="invalid_request", error_description="Bearer token required"'
    );
    expect(buildBearerChallenge('invalid_token')).toBe(
      'Bearer realm="n8n-mcp", error="invalid_token", error_description="Invalid bearer token"'
    );
    expect(buildBearerChallenge('no_auth_header', 'x', {})).toBe('Bearer realm="x"');
  });

  it('appends resource_metadata as the last parameter for every reason', () => {
    expect(buildBearerChallenge('no_auth_header', 'n8n-mcp', { resourceMetadata: PRM })).toBe(
      `Bearer realm="n8n-mcp", resource_metadata="${PRM}"`
    );
    expect(buildBearerChallenge('invalid_auth_format', 'n8n-mcp', { resourceMetadata: PRM })).toBe(
      `Bearer realm="n8n-mcp", error="invalid_request", error_description="Bearer token required", resource_metadata="${PRM}"`
    );
    expect(buildBearerChallenge('invalid_token', 'n8n-mcp', { resourceMetadata: PRM })).toBe(
      `Bearer realm="n8n-mcp", error="invalid_token", error_description="Invalid bearer token", resource_metadata="${PRM}"`
    );
  });

  it('quotes the metadata URL like the realm', () => {
    const challenge = buildBearerChallenge('no_auth_header', 'r', { resourceMetadata: 'https://x/"q"' });
    expect(challenge).toBe('Bearer realm="r", resource_metadata="https://x/\\"q\\""');
  });

  it('produces a header an RFC 7235 parser can split on commas outside quotes', () => {
    const challenge = buildBearerChallenge('invalid_token', 'n8n-mcp', { resourceMetadata: PRM });
    const params = Object.fromEntries(
      [...challenge.replace(/^Bearer /, '').matchAll(/(\w+)="((?:[^"\\]|\\.)*)"/g)].map(m => [m[1], m[2]])
    );
    expect(params).toEqual({
      realm: 'n8n-mcp',
      error: 'invalid_token',
      error_description: 'Invalid bearer token',
      resource_metadata: PRM,
    });
  });
});
