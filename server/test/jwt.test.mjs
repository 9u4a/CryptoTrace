// JWT apply location: view as {header, payload}, re-sign on send, keep an unchanged token. Keys are made up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createEngine } from '../src/engine.mjs';
import { claimTiming } from '../src/jwt.mjs';

const SECRET = 'cov-jwt-secret-01';
const b64u = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
const hs256 = (header, payload, key = SECRET) => {
  const input = `${b64u(header)}.${b64u(payload)}`;
  return `${input}.${crypto.createHmac('sha256', key).update(input).digest('base64url')}`;
};
const verifyHs = (tok, key = SECRET) => {
  const [h, p, s] = tok.split('.');
  return crypto.createHmac('sha256', key).update(`${h}.${p}`).digest('base64url') === s;
};
const payloadOf = (tok) => JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString());

function engineWith(cipher, keys, apply) {
  const cfg = { schemaVersion: 1, profile: 'jwt', scope: [{ host: 'api.test', pathRegex: '.*' }], keys, ciphers: { j: cipher },
    apply: { request: apply, response: [] } };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-jwt-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const res = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(res.error, undefined, res.error);
  return eng;
}
const dec = (eng, request) => eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request });
const enc = (eng, request) => eng.handle({ op: 'encryptRequest', host: 'api.test', port: 443, request });

test('HS256 in a JSON field: view, edit, re-sign; unchanged token kept byte for byte', () => {
  const eng = engineWith({ jwt: true, key: 'k' }, { k: { source: 'static', value: SECRET } }, [{ in: 'json', path: '$.token', cipher: 'j' }]);
  const tok = hs256({ alg: 'HS256', typ: 'JWT' }, { sub: 'alice', role: 'user' });
  const d = dec(eng, { headers: [], body: JSON.stringify({ token: tok }), path: '/x' });
  const view = JSON.parse(d.request.body).token;
  assert.deepEqual(view.payload, { sub: 'alice', role: 'user' });
  assert.equal(view['ct-jwt'].original, tok);
  assert.equal(JSON.parse(enc(eng, d.request).request.body).token, tok, 'unchanged');
  view.payload.role = 'admin';
  const out = JSON.parse(enc(eng, { headers: [], body: JSON.stringify({ token: view }), path: '/x' }).request.body).token;
  assert.ok(verifyHs(out));
  assert.deepEqual(payloadOf(out), { sub: 'alice', role: 'admin' });
});

test('"Bearer " header value keeps its prefix', () => {
  const eng = engineWith({ jwt: { alg: 'HS256' }, key: 'k' }, { k: { value: SECRET } }, [{ in: 'header', name: 'X-Auth', cipher: 'j' }]);
  const tok = hs256({ alg: 'HS256' }, { sub: 'a' });
  const d = dec(eng, { headers: [['X-Auth', `Bearer ${tok}`]], body: '' });
  const view = JSON.parse(d.request.headers[0][1]);
  assert.equal(view['ct-jwt'].prefix, 'Bearer ');
  view.payload.sub = 'b';
  const out = enc(eng, { headers: [['X-Auth', JSON.stringify(view)]], body: '' }).request.headers[0][1];
  assert.match(out, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
  assert.ok(verifyHs(out.slice(7)));
});

test('RS256 and ES256 with a private key; the signature verifies with the public key', () => {
  for (const [alg, kind, opts, vopts] of [['RS256', 'rsa', { modulusLength: 2048 }, {}], ['ES256', 'ec', { namedCurve: 'P-256' }, { dsaEncoding: 'ieee-p1363' }]]) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync(kind, opts);
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    const eng = engineWith({ jwt: true, privateKey: 'pk' }, { pk: { value: pem } }, [{ in: 'json', path: '$.t', cipher: 'j' }]);
    const view = { header: { alg, typ: 'JWT' }, payload: { sub: 'x' } };
    const tok = JSON.parse(enc(eng, { headers: [], body: JSON.stringify({ t: view }) }).request.body).t;
    const [h, p, s] = tok.split('.');
    assert.ok(crypto.verify('sha256', Buffer.from(`${h}.${p}`), { key: publicKey, ...vopts }, Buffer.from(s, 'base64url')), alg);
  }
});

test('a changed token without a key is blocked; "none" is never produced', () => {
  const eng = engineWith({ jwt: true }, {}, [{ in: 'json', path: '$.t', cipher: 'j' }]);
  const tok = hs256({ alg: 'HS256' }, { sub: 'a' });
  const d = dec(eng, { headers: [], body: JSON.stringify({ t: tok }) });
  assert.equal(JSON.parse(enc(eng, d.request).request.body).t, tok, 'viewing and resending unchanged works without a key');
  const view = JSON.parse(d.request.body).t;
  view.payload.sub = 'b';
  const r = enc(eng, { headers: [], body: JSON.stringify({ t: view }) });
  assert.equal(r.applied[0].ok, false);
  assert.match(r.applied[0].error, /no HMAC key/);
  view.header.alg = 'none';
  const n = enc(eng, { headers: [], body: JSON.stringify({ t: view }) });
  assert.match(n.applied[0].error, /"none" is not done/);
});

test('claim timing line', () => {
  const now = Date.UTC(2026, 0, 1);
  assert.equal(claimTiming({ exp: now / 1000 - 1, iat: 1700000000 }, now), 'exp 2025-12-31T23:59:59Z (EXPIRED), iat 2023-11-14T22:13:20Z');
  assert.equal(claimTiming({ nbf: now / 1000 + 60 }, now), 'nbf 2026-01-01T00:01:00Z (NOT YET VALID)');
  assert.equal(claimTiming({ sub: 'a' }, now), null);
});
