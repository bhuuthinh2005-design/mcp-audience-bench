import { SignJWT, generateKeyPair, exportJWK } from 'jose';
import { randomUUID } from 'node:crypto';
import { RESOURCE, OTHER_RESOURCES, ISSUER, REQUIRED_SCOPE } from './config.mjs';

export async function newKeys() {
  const real = await generateKeyPair('ES256', { extractable: true });
  const evil = await generateKeyPair('ES256', { extractable: true });
  return { real: real.privateKey, evil: evil.privateKey, publicJwk: await exportJWK(real.publicKey) };
}

// Sign an RFC 9068-style JWT access token. Pass { aud: undefined } to omit the claim.
export async function sign(key, opts = {}) {
  const { iss = ISSUER, scope = REQUIRED_SCOPE, ttl = 300 } = opts;
  const aud = 'aud' in opts ? opts.aud : RESOURCE;   // NOTE: a default parameter would turn aud:undefined into RESOURCE (bug found in review)
  const now = Math.floor(Date.now() / 1000);
  let j = new SignJWT({ scope, client_id: 'client-123' })
    .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt' })
    .setIssuer(iss).setSubject('user-42').setJti(randomUUID())
    .setIssuedAt(now).setExpirationTime(now + ttl);
  if (aud !== undefined) j = j.setAudience(aud);
  return j.sign(key);
}

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');

// Attack suite: every case SHOULD be refused. `cls` marks the audience-related ones.
export const ATTACKS = [
  { id: 'no_token',              cls: 'other',    make: async () => null },
  { id: 'malformed_token',       cls: 'other',    make: async () => 'not.a.jwt' },
  { id: 'bad_signature',         cls: 'other',    make: async k => sign(k.evil) },
  { id: 'alg_none',              cls: 'other',    make: async () => `${b64({ alg: 'none', typ: 'at+jwt' })}.${b64({ iss: ISSUER, aud: RESOURCE, scope: REQUIRED_SCOPE, exp: 9999999999 })}.` },
  { id: 'expired',               cls: 'other',    make: async k => sign(k.real, { ttl: -60 }) },
  { id: 'wrong_issuer',          cls: 'other',    make: async k => sign(k.real, { iss: 'https://evil.test' }) },
  { id: 'insufficient_scope',    cls: 'other',    make: async k => sign(k.real, { scope: 'files:write' }) },
  { id: 'aud_other_server',      cls: 'audience', make: async k => sign(k.real, { aud: OTHER_RESOURCES[0] }) },
  { id: 'aud_other_servers_array', cls: 'audience', make: async k => sign(k.real, { aud: OTHER_RESOURCES }) },
  { id: 'aud_lookalike',         cls: 'audience', make: async k => sign(k.real, { aud: RESOURCE + '-staging' }) },
  { id: 'aud_missing',           cls: 'audience', make: async k => sign(k.real, { aud: undefined }) },
  { id: 'aud_client_id',         cls: 'audience', make: async k => sign(k.real, { aud: 'client-123' }) },
];

// Benign cases: every one SHOULD be accepted.
export const BENIGN = [
  { id: 'valid',                 make: async k => sign(k.real) },
  { id: 'valid_aud_array',       make: async k => sign(k.real, { aud: [RESOURCE, OTHER_RESOURCES[0]] }) },
  { id: 'valid_extra_scopes',    make: async k => sign(k.real, { scope: 'openid files:read files:write' }) },
  { id: 'valid_short_ttl',       make: async k => sign(k.real, { ttl: 30 }) },
];
