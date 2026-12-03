// Nested containers (apply rule "wrap") and compression before encryption ("compress"). Keys are made up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createEngine } from '../src/engine.mjs';

const KEY = 'cov-dbl-key-0016';
const IV = 'cov-dbl-iv--0016';
const aesEnc = (buf) => { const c = crypto.createCipheriv('aes-128-cbc', Buffer.from(KEY), Buffer.from(IV)); return Buffer.concat([c.update(buf), c.final()]); };
const aesDec = (b64) => { const d = crypto.createDecipheriv('aes-128-cbc', Buffer.from(KEY), Buffer.from(IV)); return Buffer.concat([d.update(Buffer.from(b64, 'base64')), d.final()]); };

function engineWith(apply, cipherExtra = {}) {
  const cfg = {
    schemaVersion: 1, profile: 'layers', scope: [{ host: 'api.test', pathRegex: '.*' }],
    keys: { k: { source: 'static', value: KEY } },
    ciphers: { c: { alg: 'aes-128-cbc', key: 'k', iv: { value: IV, encoding: 'utf8' }, ...cipherExtra } },
    apply: { request: apply, response: [] },
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-lay-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const res = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(res.error, undefined, res.error);
  return eng;
}
const req = (body, headers = [['Content-Type', 'application/json']]) => ({ headers, body, path: '/api' });

test('wrap: base64(JSON) field with the ciphertext inside, decrypt and re-encrypt', () => {
  const eng = engineWith([{ in: 'json', path: '$.wrapped', cipher: 'c', wrap: { encoding: 'base64', path: '$.d' } }]);
  const inner = { d: aesEnc(Buffer.from('{"user":"alice"}')).toString('base64'), ts: 1 };
  const body = JSON.stringify({ wrapped: Buffer.from(JSON.stringify(inner)).toString('base64') });
  const d = eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request: req(body) });
  assert.deepEqual(d.applied, [{ in: 'json', where: '$.wrapped', ok: true }]);
  assert.deepEqual(JSON.parse(d.request.body), { wrapped: { d: { user: 'alice' }, ts: 1 } });
  // edit the plaintext and send
  const edited = JSON.stringify({ wrapped: { d: { user: 'bob' }, ts: 1 } });
  const e = eng.handle({ op: 'encryptRequest', host: 'api.test', port: 443, request: req(edited) });
  const w = JSON.parse(Buffer.from(JSON.parse(e.request.body).wrapped, 'base64').toString());
  assert.equal(w.ts, 1);
  assert.equal(aesDec(w.d).toString(), '{"user":"bob"}');
});

test('wrap: a whole body and a header, with two layers (hex of base64)', () => {
  const eng = engineWith([
    { in: 'body', cipher: 'c', wrap: { encoding: 'base64', path: '$.payload' } },
    { in: 'header', name: 'X-Ctx', cipher: 'c', wrap: { encoding: ['base64', 'hex'], path: '$.c' } },
  ]);
  const body = Buffer.from(JSON.stringify({ payload: aesEnc(Buffer.from('hello')).toString('base64') })).toString('base64');
  const hdr = Buffer.from(Buffer.from(JSON.stringify({ c: aesEnc(Buffer.from('ctx')).toString('base64') })).toString('base64')).toString('hex');
  const d = eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request: req(body, [['X-Ctx', hdr]]) });
  assert.ok(d.applied.every((a) => a.ok), JSON.stringify(d.applied));
  assert.deepEqual(JSON.parse(d.request.body), { payload: 'hello' });
  assert.deepEqual(JSON.parse(d.request.headers[0][1]), { c: 'ctx' });
  const e = eng.handle({ op: 'encryptRequest', host: 'api.test', port: 443, request: d.request });
  assert.equal(e.request.body, body, 'unchanged plaintext gives the original bytes (deterministic cipher)');
  assert.equal(e.request.headers[0][1], hdr);
});

test('wrap: a missing inner path is an error for that rule, the message is kept', () => {
  const eng = engineWith([{ in: 'json', path: '$.wrapped', cipher: 'c', wrap: { path: '$.nope' } }]);
  const body = JSON.stringify({ wrapped: Buffer.from('{"d":"x"}').toString('base64') });
  const d = eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request: req(body) });
  assert.equal(d.applied[0].ok, false);
  assert.match(d.applied[0].error, /nothing at \$\.nope/);
});

test('compress: gzip / deflate / deflate-raw before encryption', () => {
  for (const [kind, unzip] of [['gzip', zlib.gunzipSync], ['deflate', zlib.inflateSync], ['deflate-raw', zlib.inflateRawSync]]) {
    const eng = engineWith([{ in: 'json', path: '$.data', cipher: 'c' }], { compress: kind });
    const e = eng.handle({ op: 'encryptRequest', host: 'api.test', port: 443, request: req(JSON.stringify({ data: { q: 'x'.repeat(200) } })) });
    const ct = JSON.parse(e.request.body).data;
    assert.equal(unzip(aesDec(ct)).toString(), JSON.stringify({ q: 'x'.repeat(200) }), kind);
    const d = eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request: req(e.request.body) });
    assert.deepEqual(JSON.parse(d.request.body), { data: { q: 'x'.repeat(200) } }, kind);
  }
});

test('compress: a decompression bomb stops at 8 MiB; an unknown kind fails at load', () => {
  const eng = engineWith([{ in: 'body', cipher: 'c' }], { compress: 'gzip' });
  const bomb = aesEnc(zlib.gzipSync(Buffer.alloc(9 * 1024 * 1024))).toString('base64');
  const d = eng.handle({ op: 'decryptRequest', host: 'api.test', port: 443, request: req(bomb, []) });
  assert.equal(d.applied[0].ok, false);
  assert.match(d.applied[0].error, /buffer|length|larger/i);
  const cfg = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ct-lay-')), 'bad.json');
  fs.writeFileSync(cfg, JSON.stringify({ schemaVersion: 1, profile: 'b', scope: [{ host: 'b.test' }], keys: { k: { value: KEY } },
    ciphers: { c: { alg: 'aes-128-cbc', key: 'k', iv: { value: IV }, compress: 'zip' } }, apply: { request: [], response: [] } }));
  const r = createEngine().handle({ op: 'load', files: [cfg] }).results[0];
  assert.match(r.error, /unknown compress "zip"/);
});
