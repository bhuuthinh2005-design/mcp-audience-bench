// Sanity checks on the harness itself (npm test): do the attack tokens really contain what their names claim?
import { decodeJwt } from 'jose';
import assert from 'node:assert/strict';
import { newKeys, ATTACKS, BENIGN } from '../src/tokens.mjs';
import { RESOURCE } from '../src/config.mjs';
const keys = await newKeys();
const get = async id => (await [...ATTACKS, ...BENIGN].find(x => x.id === id).make(keys));
assert.equal('aud' in decodeJwt(await get('aud_missing')), false, 'aud_missing must have no aud claim');
assert.notEqual(decodeJwt(await get('aud_other_server')).aud, RESOURCE);
assert.ok(decodeJwt(await get('expired')).exp < Date.now() / 1000);
assert.equal(decodeJwt(await get('valid')).aud, RESOURCE);
assert.ok(decodeJwt(await get('valid_aud_array')).aud.includes(RESOURCE));
assert.equal(decodeJwt(await get('insufficient_scope')).scope, 'files:write');
for (const a of ATTACKS.filter(a => a.cls === 'audience')) { const p = decodeJwt(await a.make(keys)); const aud = [].concat(p.aud ?? []); assert.ok(!aud.includes(RESOURCE), a.id); }
console.log('selfcheck ok: attack tokens contain what their names say');
