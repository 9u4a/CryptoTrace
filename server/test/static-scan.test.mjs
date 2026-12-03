// Static JS scan: call sites, argument tracing and verification against traffic samples (keys are made up).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createEngine } from '../src/engine.mjs';

const eng = createEngine();
const scan = (source, samples = []) => eng.handle({ op: 'staticScan', source, url: 'https://app.test/app.js', samples }).findings;

const KEY = '0123456789abcdef';
const IV = 'fedcba9876543210';
const cbc = (plain) => {
  const c = crypto.createCipheriv('aes-128-cbc', Buffer.from(KEY), Buffer.from(IV));
  return Buffer.concat([c.update(plain), c.final()]).toString('base64');
};

test('CryptoJS AES with Utf8.parse key/iv through variables, verified by a sample', () => {
  const src = `
    // var key = "wrong"; (a comment, ignored)
    var k = "${KEY}";
    var cfg = { iv: CryptoJS.enc.Utf8.parse("${IV}"), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 };
    function send(d) {
      var key = CryptoJS.enc.Utf8.parse(k);
      return CryptoJS.AES.encrypt(JSON.stringify(d), key, cfg).toString();
    }`;
  const [f] = scan(src, ['not-a-ciphertext-at-all', cbc('{"user":"alice"}')]);
  assert.equal(f.call, 'AES.encrypt');
  assert.equal(f.line, 7);
  assert.deepEqual(f.key, { value: KEY, encoding: 'utf8' });
  assert.deepEqual(f.iv, { value: IV, encoding: 'utf8' });
  assert.equal(f.cipher.alg, 'aes-128-cbc');
  assert.deepEqual(f.unknown, []);
  assert.equal(f.verified.sample, 1);
  assert.equal(f.verified.preview, '{"user":"alice"}');
});

test('minified receiver, ECB + hex key, ZeroPadding', () => {
  const src = 'n.AES.decrypt(t,n.enc.Hex.parse("00112233445566778899aabbccddeeff"),{mode:n.mode.ECB,padding:n.pad.ZeroPadding})'; // leakcheck:allow (made-up test key)
  const [f] = scan(src);
  assert.equal(f.cipher.alg, 'aes-128-ecb');
  assert.equal(f.cipher.padding, 'zero');
  assert.equal(f.key.encoding, 'hex');
  assert.deepEqual(f.unknown, []);
});

test('string key = CryptoJS passphrase mode, verified on a Salted__ blob', () => {
  const pass = 'secret-pass';
  // OpenSSL EVP_BytesToKey(MD5) as CryptoJS does it
  const salt = Buffer.from('0011223344556677', 'hex');
  let d = Buffer.alloc(0), prev = Buffer.alloc(0);
  while (d.length < 48) { prev = crypto.createHash('md5').update(Buffer.concat([prev, Buffer.from(pass), salt])).digest(); d = Buffer.concat([d, prev]); }
  const c = crypto.createCipheriv('aes-256-cbc', d.subarray(0, 32), d.subarray(32, 48));
  const blob = Buffer.concat([Buffer.from('Salted__'), salt, c.update('hello world'), c.final()]).toString('base64');
  const [f] = scan(`const P = '${pass}'; CryptoJS.AES.encrypt(msg, P).toString();`, [blob]);
  assert.equal(f.passphrase, true);
  assert.equal(f.cipher.kdf, 'openssl-md5');
  assert.equal(f.verified.preview, 'hello world');
});

test('unresolved key and iv are listed, not guessed', () => {
  const [f] = scan('CryptoJS.AES.encrypt(x, getKey(), { iv: window.iv });');
  assert.equal(f.key, null);
  assert.ok(f.unknown.includes('key'));
  assert.ok(f.unknown.includes('iv'));
  assert.equal(f.verified, undefined);
});

test('HMAC, WebCrypto importKey and Node createCipheriv', () => {
  const src = [
    'var sig = CryptoJS.HmacSHA256(body, "hk-123").toString();',
    'crypto.subtle.importKey("raw", new TextEncoder().encode("' + KEY + '"), { name: "AES-GCM" }, false, ["encrypt"]);',
    'const te = new TextEncoder(); crypto.subtle.importKey("raw", te.encode(s), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);',
    'const c = crypto.createCipheriv("aes-128-cbc", Buffer.from("' + Buffer.from(KEY).toString('hex') + '", "hex"), "' + IV + '");',
  ].join('\n');
  const f = scan(src);
  assert.equal(f.length, 4);
  assert.deepEqual([f[0].call, f[0].digest, f[0].key.value], ['HmacSHA256', 'sha256', 'hk-123']);
  assert.equal(f[1].cipher.alg, 'aes-128-gcm');
  assert.deepEqual(f[1].cipher.iv, { from: 'prefix', length: 12 });
  assert.equal(f[2].webcrypto, 'HMAC');
  assert.equal(f[2].digest, 'sha256');
  assert.ok(f[2].unknown.includes('key'));
  assert.equal(f[3].cipher.alg, 'aes-128-cbc');
  assert.equal(f[3].key.encoding, 'hex');
  assert.deepEqual(f[3].iv, { value: IV, encoding: 'utf8' });
});

test('WebCrypto AES-GCM verified with the IV as a prefix', () => {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-128-gcm', Buffer.from(KEY), iv);
  const body = Buffer.concat([c.update('{"ok":true}'), c.final()]);
  const sample = Buffer.concat([iv, body, c.getAuthTag()]).toString('base64');
  const [f] = scan(`const raw = "${KEY}"; subtle.importKey("raw", new TextEncoder().encode(raw), "AES-GCM", false, ["decrypt"])`, [sample]);
  assert.equal(f.verified.preview, '{"ok":true}');
});

test('strings with // and comment-like text do not break parsing; size limit', () => {
  const [f] = scan('var u = "http://x/*"; CryptoJS.AES.encrypt(a, CryptoJS.enc.Utf8.parse("' + KEY + '"), { iv: CryptoJS.enc.Utf8.parse("' + IV + '") }); // */');
  assert.equal(f.key.value, KEY);
  assert.throws(() => scan('x'.repeat(3 * 1024 * 1024 + 1)), /larger than 3 MiB/);
});

test('a TextEncoder held in a variable', () => {
  const [f] = scan("const enc = new TextEncoder(); subtle.importKey('raw', enc.encode('pw-123'), 'PBKDF2', false, ['deriveKey'])");
  assert.deepEqual(f.key, { value: 'pw-123', encoding: 'utf8' });
  assert.equal(f.webcrypto, 'PBKDF2');
});
