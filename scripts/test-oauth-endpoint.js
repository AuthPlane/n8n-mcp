#!/usr/bin/env node
/**
 * Exercise an n8n-mcp server running with AUTH_MODE=oauth the way an MCP client
 * does: discovery from the 401 challenge, the metadata document, the
 * authorization server's metadata, a client_credentials token, then the MCP
 * handshake and two tool calls over Streamable HTTP (SSE-framed answers are
 * parsed). Sibling of scripts/test-mcp-endpoint.js.
 *
 * Usage:
 *   MCP_URL=http://localhost:3000/mcp CLIENT_ID=... CLIENT_SECRET=... \
 *   SCOPE="n8n:docs n8n:workflows:read" node scripts/test-oauth-endpoint.js
 *
 * Without CLIENT_ID/CLIENT_SECRET the script stops after discovery.
 */
const MCP_URL = process.env.MCP_URL || 'http://localhost:3000/mcp';
const SCOPE = process.env.SCOPE || 'n8n:docs';
const { CLIENT_ID, CLIENT_SECRET } = process.env;

const step = (title) => console.log(`\n== ${title}`);
const fail = (message) => { console.error(`FAIL: ${message}`); process.exit(1); };

/** Read a JSON-RPC result out of a JSON or text/event-stream response. */
async function readRpc(response) {
  const text = await response.text();
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('text/event-stream')) {
    const messages = text.split('\n').filter(l => l.startsWith('data:')).map(l => JSON.parse(l.slice(5).trim()));
    return messages.find(m => m.result !== undefined || m.error !== undefined) ?? messages.at(-1);
  }
  return text ? JSON.parse(text) : undefined;
}

async function rpc(body, token, sessionId) {
  const response = await fetch(MCP_URL, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
    },
    body: JSON.stringify(body),
  });
  return { response, rpc: response.status === 202 ? undefined : await readRpc(response) };
}

(async () => {
  step('1. POST without a token');
  const unauth = await fetch(MCP_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'probe', version: '1' } } }),
  });
  const challenge = unauth.headers.get('www-authenticate') || '';
  console.log(`${unauth.status} ${challenge}`);
  if (unauth.status !== 401) fail(`expected 401, got ${unauth.status}`);
  const prmUrl = /resource_metadata="([^"]+)"/.exec(challenge)?.[1];
  if (!prmUrl) fail('challenge carries no resource_metadata — is the server running with AUTH_MODE=oauth?');

  step(`2. Protected Resource Metadata ${prmUrl}`);
  const prm = await (await fetch(prmUrl)).json();
  console.log(JSON.stringify(prm));
  const issuer = prm.authorization_servers?.[0];
  if (!issuer) fail('metadata lists no authorization server');

  step(`3. Authorization server metadata ${issuer}`);
  const asMeta = await (await fetch(`${issuer.replace(/\/$/, '')}/.well-known/oauth-authorization-server`)).json();
  console.log(`token_endpoint: ${asMeta.token_endpoint}`);
  console.log(`authorization_endpoint: ${asMeta.authorization_endpoint}`);

  if (!CLIENT_ID || !CLIENT_SECRET) {
    console.log('\nSet CLIENT_ID and CLIENT_SECRET to continue with a token.');
    return;
  }

  step(`4. client_credentials token (resource=${prm.resource}, scope=${SCOPE})`);
  const tokenResponse = await fetch(asMeta.token_endpoint, {
    method: 'POST',
    headers: {
      authorization: `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ grant_type: 'client_credentials', scope: SCOPE, resource: prm.resource }),
  });
  const tokenJson = await tokenResponse.json();
  if (!tokenResponse.ok) fail(`token request: ${tokenResponse.status} ${JSON.stringify(tokenJson)}`);
  const token = tokenJson.access_token;
  console.log(`token: ${token.slice(0, 16)}… scope="${tokenJson.scope ?? SCOPE}"`);

  step('5. initialize');
  const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test-oauth-endpoint', version: '1' } } }, token);
  const sessionId = init.response.headers.get('mcp-session-id');
  console.log(`${init.response.status} session=${sessionId} server=${init.rpc?.result?.serverInfo?.name} ${init.rpc?.result?.serverInfo?.version}`);
  if (init.response.status !== 200 || !sessionId) fail(`initialize failed: ${JSON.stringify(init.rpc)}`);

  await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' }, token, sessionId);

  step('6. tools/list');
  const list = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, token, sessionId);
  console.log(`${list.response.status} ${list.rpc?.result?.tools?.length ?? 0} tools`);

  step('7. tools/call search_nodes (n8n:docs)');
  const search = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'search_nodes', arguments: { query: 'slack', limit: 1 } } }, token, sessionId);
  console.log(`${search.response.status} isError=${search.rpc?.result?.isError ?? false} ${String(search.rpc?.result?.content?.[0]?.text ?? search.rpc?.error?.message).slice(0, 120)}…`);

  step('8. tools/call n8n_create_workflow (n8n:workflows:write)');
  const started = Date.now();
  const create = await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'n8n_create_workflow', arguments: { name: 'probe', nodes: [], connections: {} } } }, token, sessionId);
  const text = create.rpc?.result?.content?.[0]?.text ?? JSON.stringify(create.rpc?.error);
  console.log(`${create.response.status} in ${Date.now() - started}ms isError=${create.rpc?.result?.isError ?? false}`);
  console.log(text.slice(0, 400));

  step('9. DELETE session');
  const del = await fetch(MCP_URL, { method: 'DELETE', headers: { authorization: `Bearer ${token}`, 'mcp-session-id': sessionId } });
  console.log(del.status);
})().catch(error => fail(error.stack || String(error)));
