// Workbench op: encrypt / decrypt / digest / verify with a cipher typed by hand (keys below are made up).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createEngine } from '../src/engine.mjs';

const eng = createEngine();
const run = (args) => eng.handle({ op: 'adhoc', ...args });
const KEY = { value: '0123456789abcdef', encoding: 'utf8' };
const IV = { value: 'fedcba9876543210', encoding: 'utf8' };

test('AES-CBC round trip matches Node', () => {
  const cipher = { alg: 'aes-128-cbc', iv: IV, outEncoding: 'base64' };
  const ct = run({ action: 'encrypt', cipher, key: KEY, value: '{"a":1}' }).value;
  const c = crypto.createCipheriv('aes-128-cbc', Buffer.from(KEY.value), Buffer.from(IV.value));
  assert.equal(ct, Buffer.concat([c.update('{"a":1}'), c.final()]).toString('base64'));
  assert.equal(run({ action: 'decrypt', cipher, key: KEY, value: ct }).value, '{"a":1}');
});

test('IV prefix, field IV and hex key', () => {
  const key = { value: '00112233445566778899aabbccddeeff', encoding: 'hex' }; // leakcheck:allow (made-up test key)
  const pre = { alg: 'aes-128-cbc', iv: { from: 'prefix' } };
  const ct = run({ action: 'encrypt', cipher: pre, key, value: 'hi' }).value;
  assert.equal(run({ action: 'decrypt', cipher: pre, key, value: ct }).value, 'hi');
  const field = { alg: 'aes-128-gcm', iv: { from: 'field', in: 'json', path: '$.iv' } };
  const enc = run({ action: 'encrypt', cipher: field, key, value: 'hi' });
  assert.ok(enc.iv);
  assert.equal(run({ action: 'decrypt', cipher: field, key, value: enc.value, iv: enc.iv }).value, 'hi');
});

test('RSA: public key encrypts, private key decrypts', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  const cipher = { alg: 'rsa', padding: 'oaep' };
  const pub = { value: publicKey.export({ type: 'spki', format: 'pem' }) };
  const priv = { value: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
  const ct = run({ action: 'encrypt', cipher, key: pub, value: 'pw' }).value;
  assert.equal(run({ action: 'decrypt', cipher, key: priv, value: ct }).value, 'pw');
  assert.throws(() => run({ action: 'decrypt', cipher, key: pub, value: ct }), /private key/);
});

test('code-running and browser ciphers are refused', () => {
  for (const f of ['custom', 'oracle', 'identify']) {
    assert.throws(() => run({ action: 'encrypt', cipher: { alg: 'aes-128-cbc', [f]: 'x' }, key: KEY, value: 'a' }), /not available in the Workbench/);
  }
});

test('hmac / hash output encodings', () => {
  const want = crypto.createHmac('sha256', 'k').update('body').digest();
  assert.equal(run({ action: 'hmac', alg: 'sha256', key: { value: 'k' }, value: 'body' }).value, want.toString('hex'));
  assert.equal(run({ action: 'hmac', alg: 'sha256', key: { value: 'k' }, value: 'body', outEncoding: 'base64' }).value, want.toString('base64'));
  assert.equal(run({ action: 'hash', alg: 'md5', value: 'x' }).value, crypto.createHash('md5').update('x').digest('hex'));
});

test('verify: bare, upper hex, prefixed and t=..,v1= forms', () => {
  const k = { value: 'k' };
  const h = (s) => crypto.createHmac('sha256', 'k').update(s).digest();
  let r = run({ action: 'verify', key: k, value: 'body', signature: h('body').toString('base64') });
  assert.equal(r.matched, true);
  assert.equal(r.encoding, 'base64');
  r = run({ action: 'verify', key: k, value: 'body', signature: h('body').toString('hex').toUpperCase() });
  assert.equal(r.encoding, 'hex-upper');
  r = run({ action: 'verify', key: k, value: 'body', signature: 'sha256=' + h('body').toString('hex') });
  assert.match(r.note, /form sha256=/);
  r = run({ action: 'verify', key: k, value: 'body', signature: `t=1700000000,v1=${h('1700000000.body').toString('hex')}` });
  assert.equal(r.matched, true);
  assert.match(r.note, /"1700000000\." \+ input/);
  r = run({ action: 'verify', key: { value: 'other' }, value: 'body', signature: h('body').toString('hex') });
  assert.equal(r.matched, false);
  r = run({ action: 'verify', key: k, value: 'body', signature: crypto.createHmac('sha1', 'k').update('body').digest('hex') });
  assert.match(r.note, /20 bytes, sha256 gives 32/);
});
