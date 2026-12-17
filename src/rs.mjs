// A small MCP-shaped resource server: JSON-RPC over POST /mcp, Bearer auth, RFC 9728 metadata.
// Only the authorisation layer is under test; this is NOT a full MCP transport implementation.
import http from 'node:http';
import { compactVerify, importJWK } from 'jose';
import { RESOURCE, ISSUER, REQUIRED_SCOPE, SECRET } from './config.mjs';

export async function makeVerifier({ jwk, checks }) {
  const key = await importJWK(jwk, 'ES256');
  return async function verify(authHeader) {
    if (!authHeader || !/^Bearer\s+\S+$/i.test(authHeader)) return { status: 401, reason: 'no_token' };
    const token = authHeader.replace(/^Bearer\s+/i, '');
    let payload;
    try {
      const r = await compactVerify(token, key, { algorithms: ['ES256'] });
      payload = JSON.parse(new TextDecoder().decode(r.payload));
    } catch { return { status: 401, reason: 'bad_signature_or_format' }; }
    const now = Math.floor(Date.now() / 1000);
    if (checks.exp && !(typeof payload.exp === 'number' && payload.exp > now)) return { status: 401, reason: 'expired' };
    if (checks.iss && payload.iss !== ISSUER) return { status: 401, reason: 'wrong_issuer' };
    if (checks.aud) {
      const aud = Array.isArray(payload.aud) ? payload.aud : payload.aud === undefined ? [] : [payload.aud];
      if (!aud.includes(RESOURCE)) return { status: 401, reason: 'wrong_audience' };   // exact string match
    }
    if (checks.scope) {
      const scopes = typeof payload.scope === 'string' ? payload.scope.split(' ') : [];
      if (!scopes.includes(REQUIRED_SCOPE)) return { status: 403, reason: 'insufficient_scope' };
    }
    return { status: 200, reason: 'ok', sub: payload.sub };
  };
}

export async function startServer({ jwk, checks }) {
  const verify = await makeVerifier({ jwk, checks });
  const server = http.createServer(async (req, res) => {
    const base = `http://${req.headers.host}`;
    const metaUrl = `${base}/.well-known/oauth-protected-resource`;
    if (req.method === 'GET' && req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ resource: RESOURCE, authorization_servers: [ISSUER], scopes_supported: [REQUIRED_SCOPE] }));
    }
    if (req.method !== 'POST' || req.url !== '/mcp') { res.writeHead(404); return res.end(); }
    const chunks = []; for await (const c of req) chunks.push(c);
    const v = await verify(req.headers.authorization);
    if (v.status !== 200) {
      const ch = v.status === 401
        ? `Bearer resource_metadata="${metaUrl}", scope="${REQUIRED_SCOPE}"`
        : `Bearer error="insufficient_scope", scope="${REQUIRED_SCOPE}", resource_metadata="${metaUrl}"`;
      res.writeHead(v.status, { 'www-authenticate': ch, 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: v.reason }));
    }
    let rpc = {}; try { rpc = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch {}
    const result = rpc.method === 'tools/list'
      ? { tools: [{ name: 'read_file' }] }
      : { content: [{ type: 'text', text: SECRET }] };
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? 1, result }));
  });
  server.keepAliveTimeout = 30000;
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return server;
}

// Child-process entry: `process.send({type:'ready', port})` after init.
if (process.send) {
  process.on('message', async (m) => {
    if (m.type === 'init') {
      const s = await startServer({ jwk: m.jwk, checks: m.checks });
      process.send({ type: 'ready', port: s.address().port });
    }
    if (m.type === 'exit') process.exit(0);
  });
  process.send({ type: 'spawned' });
}
