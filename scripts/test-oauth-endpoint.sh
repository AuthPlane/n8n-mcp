#!/usr/bin/env bash
# Exercise an n8n-mcp server running with AUTH_MODE=oauth, end to end with curl:
# discovery from the 401 challenge, the metadata document, a client_credentials
# token, initialize, tools/list and one tool call.
#
# Usage:
#   MCP_URL=http://localhost:3000/mcp CLIENT_ID=... CLIENT_SECRET=... \
#   SCOPE="n8n:docs n8n:workflows:read" ./scripts/test-oauth-endpoint.sh
#
# CLIENT_ID/CLIENT_SECRET are a client_credentials client at the authorization
# server, allowed to request SCOPE for this resource. Without them the script
# stops after the discovery steps. Streamable HTTP answers may be SSE-framed;
# this script prints them as received. scripts/test-oauth-endpoint.js parses them.
set -u

MCP_URL="${MCP_URL:-http://localhost:3000/mcp}"
SCOPE="${SCOPE:-n8n:docs}"
H='content-type: application/json'
A='accept: application/json, text/event-stream'
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-oauth-endpoint","version":"1"}}}'

step() { printf '\n== %s\n' "$1"; }

step "1. POST without a token (expect 401 with resource_metadata)"
HEADERS=$(curl -s -D - -o /dev/null -X POST "$MCP_URL" -H "$H" -H "$A" -d "$INIT")
echo "$HEADERS" | grep -iE '^HTTP|^www-authenticate'
PRM_URL=$(echo "$HEADERS" | grep -i '^www-authenticate' | sed -n 's/.*resource_metadata="\([^"]*\)".*/\1/p' | tr -d '\r')
if [ -z "$PRM_URL" ]; then echo "no resource_metadata in the challenge — is AUTH_MODE=oauth?"; exit 1; fi

step "2. Protected Resource Metadata: $PRM_URL"
PRM=$(curl -s "$PRM_URL"); echo "$PRM"
ISSUER=$(echo "$PRM" | sed -n 's/.*"authorization_servers":\["\([^"]*\)".*/\1/p')
RESOURCE=$(echo "$PRM" | sed -n 's/.*"resource":"\([^"]*\)".*/\1/p')

step "3. Authorization server metadata: $ISSUER"
AS_META=$(curl -s "$ISSUER/.well-known/oauth-authorization-server")
TOKEN_ENDPOINT=$(echo "$AS_META" | sed -n 's/.*"token_endpoint":"\([^"]*\)".*/\1/p')
echo "token_endpoint: $TOKEN_ENDPOINT"

if [ -z "${CLIENT_ID:-}" ] || [ -z "${CLIENT_SECRET:-}" ]; then
  echo; echo "Set CLIENT_ID and CLIENT_SECRET to continue with a token."; exit 0
fi

step "4. client_credentials token for resource=$RESOURCE scope=$SCOPE"
TOKEN_JSON=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST "$TOKEN_ENDPOINT" \
  --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=$SCOPE" --data-urlencode "resource=$RESOURCE")
TOKEN=$(echo "$TOKEN_JSON" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
if [ -z "$TOKEN" ]; then echo "token request failed: $TOKEN_JSON"; exit 1; fi
echo "token: ${TOKEN:0:16}…"

step "5. initialize"
INIT_RESP=$(curl -s -D - -X POST "$MCP_URL" -H "$H" -H "$A" -H "authorization: Bearer $TOKEN" -d "$INIT")
echo "$INIT_RESP" | grep -iE '^HTTP|^mcp-session-id'
SID=$(echo "$INIT_RESP" | grep -i '^mcp-session-id' | sed 's/^[^:]*: *//' | tr -d '\r')
if [ -z "$SID" ]; then echo "no session id"; echo "$INIT_RESP" | tail -5; exit 1; fi

step "6. notifications/initialized"
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$MCP_URL" -H "$H" -H "$A" -H "authorization: Bearer $TOKEN" -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

step "7. tools/list"
curl -s -X POST "$MCP_URL" -H "$H" -H "$A" -H "authorization: Bearer $TOKEN" -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | head -c 400; echo

step "8. tools/call search_nodes (needs n8n:docs)"
curl -s -X POST "$MCP_URL" -H "$H" -H "$A" -H "authorization: Bearer $TOKEN" -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_nodes","arguments":{"query":"slack","limit":1}}}' | head -c 400; echo

step "9. tools/call n8n_create_workflow (needs n8n:workflows:write — a tool error if the token lacks it)"
curl -s -X POST "$MCP_URL" -H "$H" -H "$A" -H "authorization: Bearer $TOKEN" -H "mcp-session-id: $SID" \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"n8n_create_workflow","arguments":{"name":"probe","nodes":[],"connections":{}}}}' | head -c 600; echo

step "10. DELETE session"
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE "$MCP_URL" -H "authorization: Bearer $TOKEN" -H "mcp-session-id: $SID"
