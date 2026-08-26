# OAuth 2.1 Authentication (`AUTH_MODE=oauth`)

n8n-mcp's HTTP mode can run as an OAuth 2.1 resource server backed by [AuthPlane](https://authplane.com), using the `@authplane/sdk` and `@authplane/mcp` packages. Clients obtain an access token from the authorization server through the standard MCP authorization flow (browser consent, PKCE, dynamic or metadata-based client registration) and present it as a bearer token; n8n-mcp verifies it locally, enforces per-tool scopes, and writes an audit trail attributed to the token's subject.

The default, `AUTH_MODE=token`, is unchanged: a single shared `AUTH_TOKEN`. This document covers `AUTH_MODE=oauth` only.

## When to use it

- You want MCP clients to authenticate without copying a shared secret into their configuration — Claude Desktop, Claude.ai web, Claude Code, MCP Inspector and any client that implements the MCP authorization specification discover the authorization server and run the consent flow themselves.
- Several people or agents share one deployment and you need to know who did what, or to give them different permissions (read-only, documentation-only, no credentials access).
- You need to cut a specific client off without rotating a secret everybody else uses.

If one person runs one server for themselves, `AUTH_TOKEN` is the simpler choice.

## Requirements

- An AuthPlane authorization server reachable from n8n-mcp (for local development, the Docker image on `http://localhost:9000` with `AUTHPLANE_DEV_MODE=true`).
- Node.js 20.19 or later, or 22.12 or later: the AuthPlane packages are ES modules loaded from this CommonJS build through `require(esm)`. The published Docker image (Node 22) satisfies this.
- The server's public URL, because the resource URI must be known exactly.

## Quick start

1. Register the resource at the authorization server with the **exact** canonical URI of the MCP endpoint and the scopes below. With the AuthPlane admin API:

   ```bash
   curl -X POST "$ADMIN_URL/admin/resources" -H "Authorization: Bearer $ADMIN_KEY" -H 'content-type: application/json' -d '{
     "slug": "n8n-mcp", "display_name": "n8n-mcp", "backend_kind": "mint",
     "uri": "https://n8n-mcp.example.com/mcp",
     "scopes": [
       {"name": "n8n:docs", "description": "Node documentation, validation, templates"},
       {"name": "n8n:workflows:read", "description": "Read workflows, versions, folders, data tables, evaluations"},
       {"name": "n8n:workflows:write", "description": "Create, update, delete workflows and related objects"},
       {"name": "n8n:executions", "description": "Run workflows, read and delete executions"},
       {"name": "n8n:credentials", "description": "Manage n8n credentials"}
     ]
   }'
   ```

2. Start n8n-mcp:

   ```bash
   MCP_MODE=http AUTH_MODE=oauth \
   AUTHPLANE_ISSUER=https://auth.example.com \
   BASE_URL=https://n8n-mcp.example.com \
   npm run start:http
   ```

   The log shows `Authentication: OAuth 2.1` and the metadata URL. A misconfiguration, or an authorization server that cannot be reached, stops startup with a message naming the variable.

3. Point a client at `https://n8n-mcp.example.com/mcp` with no token configured. The client receives a 401 whose `WWW-Authenticate` header names the metadata document, reads the authorization server from it, and opens the consent flow:

   ```bash
   claude mcp add --transport http n8n https://n8n-mcp.example.com/mcp
   ```

   or, with MCP Inspector, enter the URL and connect.

## Running it locally

The settings above are environment variables, so the obvious move is to put them in the repository's `.env`. **Do not.** `tests/setup/test-env.ts` loads the repo-root `.env` into every vitest run, ahead of `.env.test`, so `AUTH_MODE=oauth` there puts the whole suite in oauth mode and fails the tests that assert token mode is unchanged — locally only, which is worse than failing everywhere, because the suite still looks like it is telling you the truth.

Keep a local oauth profile in its own file instead. Any name matching `.env*.local` is already gitignored and is not read by the test setup:

```bash
# .env.oauth.local
MCP_MODE=http
AUTH_MODE=oauth
AUTHPLANE_ISSUER=http://localhost:9000
AUTHPLANE_RESOURCE=http://localhost:3000/mcp
AUTHPLANE_DEV_MODE=true       # required for http:// issuer/resource
PORT=3000
```

Then load it only when starting the server:

```bash
set -a; . ./.env.oauth.local; set +a; node dist/mcp/index.js
```

```powershell
Get-Content .env.oauth.local | Where-Object { $_ -match '^\s*[^#].*=' } |
  ForEach-Object { $n, $v = $_ -split '=', 2; Set-Item "env:$($n.Trim())" $v.Trim() }
node dist/mcp/index.js
```

`AUTHPLANE_DEV_MODE=true` is required whenever the issuer or the resource is `http://`; without it startup refuses, by design. The resource URI must match what is registered at the authorization server exactly — `http://localhost:3000/mcp`, not `127.0.0.1`, and no trailing slash.

To exercise the `n8n_*` tools' scopes you also need `N8N_API_URL` and `N8N_API_KEY` set: without them those tools are not advertised at all, so there is nothing for the write scopes to gate. Pointing them at an unreachable address (`http://127.0.0.1:9`) is enough to make the tools appear — a call that passes the scope check then fails with a connection error, which is a tool error rather than a scope error, and that is exactly the distinction worth confirming.

## How it works

### Routes

| Route | In `oauth` mode |
|---|---|
| `GET /` | Public. `authentication.type` is `OAuth 2.1`, with the resource URI, metadata URL, authorization servers and scopes. |
| `GET /health` | Public, unchanged. |
| `GET /.well-known/oauth-protected-resource/mcp` | Public. RFC 9728 Protected Resource Metadata. The path follows the resource URI; a resource of `https://host/` serves it at `/.well-known/oauth-protected-resource`. |
| `GET /.well-known/oauth-protected-resource` | Public. The same document, for clients that probe the root path before seeing a challenge. |
| `POST /mcp`, `GET /mcp`, `DELETE /mcp` | Access token required. |
| `GET /sse`, `POST /messages` | Access token required (legacy SSE transport, deprecated but still served). |

### Startup

1. `AUTH_MODE` is parsed. `token` and `oauth` are the only values; anything else refuses to start.
2. The `AUTHPLANE_*` and `MCP_AUTH_*` variables are validated. `AUTH_TOKEN`, if set, is ignored with a warning.
3. The authorization server's metadata (RFC 8414) and signing keys (JWKS) are fetched. Failure stops startup.
4. Routes are registered, including the metadata document.

### Each request

1. The rate limiter runs first, as in token mode; failed authentications count towards it.
2. The `Authorization` header is read. A missing header, a scheme other than `Bearer` (or `DPoP` when enabled), or a malformed value answers 401 with the same JSON-RPC body token mode uses (`{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized"},"id":null}`) and a challenge such as:

   ```
   WWW-Authenticate: Bearer realm="n8n-mcp", error="invalid_token", error_description="Invalid bearer token", resource_metadata="https://n8n-mcp.example.com/.well-known/oauth-protected-resource/mcp"
   ```

   Tokens are accepted from the `Authorization` header only, never from the query string.
3. The token is verified locally: signature against the cached JWKS (unknown `kid` triggers a refresh, so key rotation needs no restart), issuer, audience equal to the resource URI, expiry and not-before with the configured skew, algorithm allowlist. Optionally the DPoP proof and the revocation status (below).
4. If the authorization server cannot be reached for a check that needs it, the answer is 503, not a pass.
5. On success the identity is attached to the request. The MCP SDK transports forward it to the tool handler as `extra.authInfo`.
6. On `initialize`, the new session is bound to the token subject. Later requests for that session from a different subject get 401.
7. Multi-tenant headers (`x-n8n-url`, `x-n8n-key`) are processed exactly as in token mode. The access token identifies the caller; those headers still carry the n8n credentials. The access token is never used as an n8n API key.
8. In the tool handler, after `DISABLED_TOOLS` and `DISABLED_TOOL_OPERATIONS`, the tool's required scope is compared with the token's scopes. A missing scope returns a tool error (`isError: true`) describing the required and granted scopes. It is never an HTTP error: by then the request is inside the MCP stream, and an HTTP-level refusal would leave the client waiting.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_MODE` | `token` | `token` = shared `AUTH_TOKEN`, unchanged. `oauth` = this document. Any other value refuses to start. |
| `AUTHPLANE_ISSUER` | — | Authorization server issuer URL. Required. |
| `AUTHPLANE_RESOURCE` | `<BASE_URL or PUBLIC_URL>/mcp` | Canonical resource URI: the value registered at the authorization server and carried in the token audience. Lowercase scheme and host, no query or fragment, no trailing slash except on a bare origin. Required when neither `BASE_URL` nor `PUBLIC_URL` is set; never derived from request headers. |
| `AUTHPLANE_SCOPES` | all five scopes | Scopes published in the metadata document. |
| `AUTHPLANE_ALLOWED_ALGORITHMS` | `ES256,RS256` | JWT signing algorithms accepted. `none` and HMAC algorithms are refused. |
| `AUTHPLANE_CLOCK_SKEW_SECONDS` | `30` | Tolerance for `exp`/`nbf`. 0–300. |
| `AUTHPLANE_REALM` | `n8n-mcp` | Realm in challenges. |
| `AUTHPLANE_DEV_MODE` | `false` | Allows `http://` for the issuer and resource and relaxes outbound SSRF checks. Local development only. |
| `AUTHPLANE_CLIENT_ID` / `AUTHPLANE_CLIENT_SECRET` | — | Credentials of this server at the authorization server. Required for revocation checks. Set both or neither. |
| `MCP_AUTH_ENFORCE_SCOPES` | `true` | `false` authenticates only; any token may call any tool. |
| `MCP_AUTH_DPOP` | `off` | `off`, `optional`, `required`. See DPoP. |
| `MCP_AUTH_REVOCATION_CHECK` | `false` | Introspect every token at the authorization server. See Revocation. |
| `MCP_AUTH_BIND_SESSION` | `true` | Bind each MCP session to the subject that opened it. |
| `MCP_AUTH_AUDIT` | `true` | Write audit records to the log. |
| `MCP_AUTH_AUDIT_FILE` | — | Also append them, one JSON object per line, to this file. |

`AUTH_RATE_LIMIT_WINDOW`, `AUTH_RATE_LIMIT_MAX`, `CORS_ORIGIN`, `TRUST_PROXY`, `ENABLE_MULTI_TENANT`, `DISABLED_TOOLS`, `DISABLED_TOOL_OPERATIONS` and the rest apply unchanged.

## Scopes

| Scope | Tools |
|---|---|
| `n8n:docs` | `search_nodes`, `get_node`, `validate_node`, `validate_workflow`, `search_templates`, `get_template`, `tools_documentation` |
| `n8n:workflows:read` | `n8n_list_workflows`, `n8n_get_workflow`, `n8n_validate_workflow`, `n8n_health_check`, `n8n_audit_instance`; and the read operations of `n8n_workflow_versions` (`list`, `get`), `n8n_manage_folders` (`list`, `get`), `n8n_manage_datatable` (`listTables`, `getTable`, `getRows`), `n8n_evaluations` (`list_runs`, `get_run`, `list_cases`) |
| `n8n:workflows:write` | `n8n_create_workflow`, `n8n_update_full_workflow`, `n8n_update_partial_workflow`, `n8n_delete_workflow`, `n8n_autofix_workflow`, `n8n_deploy_template`; and every other operation of the four tools above |
| `n8n:executions` | `n8n_executions`, `n8n_test_workflow` |
| `n8n:credentials` | `n8n_manage_credentials` |

Scopes are flat: `n8n:workflows:write` does not imply `n8n:workflows:read`. Grant both to a client that needs both. A tool not in this table — for example one added through the `additionalTools` hook — requires `n8n:workflows:write`. `initialize`, `tools/list`, `ping` and notifications need a valid token but no scope; `tools/list` returns the full tool list regardless of scopes, and the check happens on `tools/call`.

Scopes narrow access; they never widen it. A tool removed with `DISABLED_TOOLS` stays unavailable whatever the token says.

## DPoP

With `MCP_AUTH_DPOP=optional`, tokens bound to a client key (RFC 9449) are verified: the proof must be signed by the bound key, name this request's method and URL, be fresh, and not have been seen before. The URL is built from the configured resource origin plus the request path — never from the `Host` header — so a proof for one deployment cannot be replayed against another behind the same proxy. Bearer-only tokens are still accepted. Challenges advertise both schemes (`..., DPoP algs="ES256 RS256"`) and the metadata document carries `dpop_signing_alg_values_supported`.

With `required`, bearer-only tokens are refused and only the DPoP challenge is sent. Most MCP clients cannot produce DPoP proofs today, so this setting logs a warning at startup; use it for machine clients you control.

The replay store is in memory and per process. Run one instance, or supply a shared store before scaling out.

## Revocation

Local verification cannot see a token revoked before its expiry. With `MCP_AUTH_REVOCATION_CHECK=true`, every request is also checked with the authorization server's introspection endpoint (RFC 7662), authenticated with `AUTHPLANE_CLIENT_ID`/`AUTHPLANE_CLIENT_SECRET`. If introspection fails for any reason — network, credentials, a 5xx — the request is refused. This is deliberate; availability never overrides revocation.

Cutting a client off: revoke its tokens (or delete the client) at the authorization server. With the check on, the next request fails with 401. Without it, the tokens remain valid until they expire; keep lifetimes short if you rely on that.

## Session binding

An MCP session id lets its holder reach that session's transport. In `oauth` mode each session remembers the token subject that created it; a request for the session with another subject's token is answered 401 and recorded. The check covers every route that acts on an existing session: `POST /mcp`, `GET /mcp` (the server-to-client stream), `DELETE /mcp` (termination) and `POST /messages` for legacy SSE. A fresh token for the same subject (refresh) keeps the session. The table is bounded to twice `N8N_MCP_MAX_SESSIONS`; an evicted entry makes its session "unbound", which re-binds to the next caller rather than to anyone in particular. The binding is per process.

## Audit trail

Each security-relevant event is logged as a structured record (`[AUTH_AUDIT] <event>`) and, with `MCP_AUTH_AUDIT_FILE`, appended as JSON lines:

```json
{"ts":"2026-08-21T15:33:24.679Z","event":"authenticated","sub":"H6Cjrf…","clientId":"H6Cjrf…","jti":"jUVnOv…","scheme":"Bearer","method":"POST","path":"/mcp","ip":"127.0.0.1"}
{"ts":"2026-08-21T15:33:24.954Z","event":"session_bound","sessionId":"f61345…","sub":"H6Cjrf…","jti":"jUVnOv…"}
{"ts":"2026-08-21T15:33:25.120Z","event":"tool_call_denied_scope","tool":"n8n_create_workflow","required":"n8n:workflows:write","granted":["n8n:docs"],"sub":"H6Cjrf…","jti":"jUVnOv…"}
```

Events: `authenticated`, `auth_failed`, `session_bound`, `session_mismatch`, `tool_call_authorized`, `tool_call_denied_scope`, `tool_call_denied_identity`. Records carry the token id (`jti`), never the token. The `ip` field is what Express reports, which honours `TRUST_PROXY`. A write failure on the audit file is logged once and never affects the request.

## Client configuration

Clients that implement MCP authorization need only the URL:

- **Claude Code**: `claude mcp add --transport http n8n https://n8n-mcp.example.com/mcp`, then `/mcp` to authenticate.
- **Claude Desktop / Claude.ai**: add the server URL as a remote MCP server; the consent flow opens in the browser.
- **MCP Inspector**: enter the URL, leave the token empty, connect.

Machine clients use `client_credentials` at the authorization server, requesting `resource=<resource URI>` and the scopes they need, and send the token as `Authorization: Bearer …`. `scripts/test-oauth-endpoint.js` shows the complete sequence.

## Known limits

- Session binding and the DPoP replay store are per process.
- `tools/list` is not filtered by scope.
- Tokens from the legacy SSE endpoints are verified per request; the stream itself is not torn down when a token expires, the next `POST /messages` fails instead.
- The embedding API (`src/mcp-engine.ts`) does its own authentication; embedders can reuse `src/auth/` but nothing is wired for them.
- Claude Desktop takes remote MCP servers as connectors and requires an `https` URL, so it cannot reach a `localhost` deployment. It also performs discovery off-machine, which means the authorization server has to be publicly reachable at its published issuer identifier too — not just the MCP endpoint. Claude Code and MCP Inspector both work against a local `http://` deployment with `AUTHPLANE_DEV_MODE=true`.

## Using another authorization server

All AuthPlane-specific code is in `src/auth/authplane.ts`, behind the `TokenVerifier` interface in `src/auth/types.ts`. Another verifier implements `verify()`, the metadata document and `close()`, and is returned from the factory the HTTP server loads in `start()`.
