// Signature values written inside a larger value ("sha256=<hex>", "t=<ts>,v1=<hex>") or re-encoded (base64,
// upper-case hex): correlate finds them, config-builder writes outEncoding/format, and the server re-creates
// the same shape on a re-signed request. All keys and hosts are made up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createEngine } from '../../server/src/engine.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const run = (file) => { const sb = { window: {}, URL, Date }; vm.runInNewContext(fs.readFileSync(path.join(HERE, file), 'utf8'), sb); return sb.window; };
const correlate = run('../correlate.js').correlate;
const buildConfig = run('../config-builder.js').buildConfig;

const KEY = 'sig-format-test-key';
const BODY = '{"amount":1200,"to":"acct-7"}';
const hmacHex = (input) => crypto.createHmac('sha256', KEY).update(input).digest('hex');

// One captured CryptoJS HMAC call + the request that carried it, run through correlate + config-builder,
// then the config is loaded and a request is re-signed.
function roundTrip(input, headerValue) {
  const rec = { lib: 'cryptojs', op: 'hmac', alg: { name: 'SHA256' }, key: { encoding: 'cryptojs', value: KEY },
    input: { encoding: 'utf8', value: input }, output: { encoding: 'hex', value: hmacHex(input) }, frame: 'https://shop.test/' };
  const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay', frame: 'https://shop.test/',
    headers: [['X-Signature', headerValue]], body: { kind: 'text', sample: BODY } };
  const records = [rec, t];
  correlate(t, records);
  assert.ok(rec.apply, 'signature not placed');
  const cfg = buildConfig(records);
  cfg.scope = [{ host: 'shop.test', pathRegex: '.*' }]; // the draft leaves the host for the user to set
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-sig-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const loaded = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(loaded.error, undefined, JSON.stringify(loaded));
  const res = eng.handle({ op: 'encryptRequest', host: 'shop.test', port: 443,
    request: { headers: [['X-Signature', 'old']], body: BODY, path: '/api/pay' } });
  assert.ok(res.applied.every((a) => a.ok), JSON.stringify(res.applied));
  return { cfg, sent: res.request.headers.find(([n]) => n === 'X-Signature')[1] };
}

test('prefixed hex signature keeps its prefix', () => {
  const { cfg, sent } = roundTrip(BODY, 'sha256=' + hmacHex(BODY));
  const rule = cfg.integrity.find((r) => r.type === 'hmac');
  assert.equal(rule.format, 'sha256={sig}');
  assert.equal(rule.outEncoding, 'hex');
  assert.equal(sent, 'sha256=' + hmacHex(BODY));
});

test('upper-case hex is written upper-case', () => {
  const { cfg, sent } = roundTrip(BODY, hmacHex(BODY).toUpperCase());
  assert.equal(cfg.integrity.find((r) => r.type === 'hmac').outEncoding, 'hex-upper');
  assert.equal(sent, hmacHex(BODY).toUpperCase());
});

test('base64 inside a key=value list', () => {
  const b64 = Buffer.from(hmacHex(BODY), 'hex').toString('base64');
  const { cfg, sent } = roundTrip(BODY, `keyId="k1",algorithm="hmac-sha256",signature="${b64}"`);
  const rule = cfg.integrity.find((r) => r.type === 'hmac');
  assert.equal(rule.outEncoding, 'base64');
  assert.equal(rule.format, 'keyId="k1",algorithm="hmac-sha256",signature="{sig}"');
  assert.equal(sent, `keyId="k1",algorithm="hmac-sha256",signature="${b64}"`);
});

test('versioned value with a signed timestamp gets a fresh {ts}', () => {
  const ts = String(Math.floor(Date.now() / 1000));
  const input = `${ts}.${BODY}`;
  const { cfg, sent } = roundTrip(input, `t=${ts},v1=${hmacHex(input)}`);
  const rule = cfg.integrity.find((r) => r.type === 'hmac');
  assert.equal(rule.format, 't={ts},v1={sig}');
  assert.equal(rule.input, '{ts}.{body}');
  assert.deepEqual(JSON.parse(JSON.stringify(cfg.integrity.find((r) => r.type === 'timestamp'))), { type: 'timestamp', format: 's', target: { in: 'none' } });
  const m = /^t=(\d{10}),v1=([0-9a-f]{64})$/.exec(sent);
  assert.ok(m, sent);
  assert.equal(m[2], hmacHex(`${m[1]}.${BODY}`));
});

test('prefix naming a different digest is flagged', () => {
  const { cfg } = roundTrip(BODY, 'sha1=' + hmacHex(BODY));
  assert.match(cfg.integrity.find((r) => r.type === 'hmac')._note, /format names sha1/);
});

test('the captured call becomes an integrity selftest that passes', () => {
  const rec = { lib: 'cryptojs', op: 'hmac', alg: { name: 'SHA256' }, key: { encoding: 'cryptojs', value: KEY },
    input: { encoding: 'utf8', value: BODY }, output: { encoding: 'hex', value: hmacHex(BODY) } };
  const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay', headers: [['X-Signature', 'sha256=' + hmacHex(BODY)]], body: { kind: 'text', sample: BODY } };
  const records = [rec, t];
  correlate(t, records);
  const cfg = buildConfig(records);
  assert.deepEqual(JSON.parse(JSON.stringify(cfg.selftest)), [{ integrity: 0, input: BODY, output: hmacHex(BODY) }]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-sig-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const res = createEngine().handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.deepEqual(res.selftest, [{ cipher: 'integrity#0', ok: true }]);
});

// ---- 0.10.0: HMAC/hash calls from WebCrypto, Node crypto and forge become integrity rules too ----
const b64 = (s, e = 'utf8') => Buffer.from(s, e).toString('base64');
function draftAndSign(rec, headerValue) {
  const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay', headers: [['X-Signature', headerValue]], body: { kind: 'text', sample: BODY } };
  const records = [rec, t];
  correlate(t, records);
  assert.ok(rec.apply, 'signature not placed');
  const cfg = buildConfig(records);
  cfg.scope = [{ host: 'shop.test', pathRegex: '.*' }];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-sig-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const loaded = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(loaded.error, undefined, JSON.stringify(loaded));
  assert.ok(loaded.selftest.every((s) => s.ok), JSON.stringify(loaded.selftest));
  const res = eng.handle({ op: 'encryptRequest', host: 'shop.test', port: 443, request: { headers: [['X-Signature', 'old']], body: BODY, path: '/api/pay' } });
  assert.ok(res.applied.every((a) => a.ok), JSON.stringify(res.applied));
  return { cfg, sent: res.request.headers.find(([n]) => n === 'X-Signature')[1] };
}

test('WebCrypto HMAC sign (hash on the key) -> hmac rule, base64 as captured', () => {
  const mac = crypto.createHmac('sha384', KEY).update(BODY).digest();
  const rec = { lib: 'webcrypto', op: 'sign', alg: { name: 'HMAC' }, keyAlg: { name: 'HMAC', hash: 'SHA-384' }, key: { encoding: 'base64', value: b64(KEY) },
    keySource: 'importKey', input: { encoding: 'base64', value: b64(BODY) }, output: { encoding: 'base64', value: mac.toString('base64') } };
  const { cfg, sent } = draftAndSign(rec, mac.toString('base64'));
  const rule = cfg.integrity.find((r) => r.type === 'hmac');
  assert.equal(rule.alg, 'sha384');
  assert.equal(rule.outEncoding, 'base64');
  assert.equal(rule.input, '{body}');
  assert.equal(sent, mac.toString('base64'));
});

test('WebCrypto HMAC sent as hex -> outEncoding hex', () => {
  const mac = crypto.createHmac('sha256', KEY).update(BODY).digest();
  const rec = { lib: 'webcrypto', op: 'sign', alg: { name: 'HMAC' }, keyAlg: { name: 'HMAC', hash: 'SHA-256' }, key: { encoding: 'base64', value: b64(KEY) },
    input: { encoding: 'base64', value: b64(BODY) }, output: { encoding: 'base64', value: mac.toString('base64') } };
  const { cfg, sent } = draftAndSign(rec, mac.toString('hex'));
  assert.equal(cfg.integrity.find((r) => r.type === 'hmac').outEncoding, 'hex');
  assert.equal(sent, mac.toString('hex'));
});

test('WebCrypto digest -> hash rule', () => {
  const d = crypto.createHash('sha256').update(BODY).digest();
  const rec = { lib: 'webcrypto', op: 'digest', alg: { name: 'SHA-256' }, input: { encoding: 'base64', value: b64(BODY) }, output: { encoding: 'base64', value: d.toString('base64') } };
  const { cfg, sent } = draftAndSign(rec, d.toString('hex'));
  const rule = cfg.integrity.find((r) => r.type === 'hash');
  assert.equal(rule.alg, 'sha256');
  assert.equal(sent, d.toString('hex'));
});

test('Node createHmac and forge HMAC -> hmac rules', () => {
  const sig = crypto.createHmac('sha256', KEY).update(BODY).digest('base64');
  const node = { lib: 'nodecrypto', op: 'hmac', alg: { name: 'sha256' }, key: { encoding: 'utf8', value: KEY },
    input: { encoding: 'utf8', value: BODY }, output: { encoding: 'base64', value: sig } };
  assert.equal(draftAndSign(node, sig).sent, sig);
  const forge = { lib: 'forge', op: 'hmac', alg: { name: 'sha256' }, key: { encoding: 'base64', value: b64(KEY) },
    input: { encoding: 'base64', value: b64(BODY) }, output: { encoding: 'base64', value: sig } };
  const hex = Buffer.from(sig, 'base64').toString('hex');
  assert.equal(draftAndSign(forge, 'sha256=' + hex).sent, 'sha256=' + hex);
});

test('RSA/ECDSA signatures are not turned into hmac rules', () => {
  const rec = { lib: 'webcrypto', op: 'sign', alg: { name: 'ECDSA', hash: 'SHA-256' }, keyAlg: { name: 'ECDSA' }, key: null,
    input: { encoding: 'base64', value: b64(BODY) }, output: { encoding: 'base64', value: b64('x'.repeat(64)) } };
  const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay', headers: [['X-Signature', b64('x'.repeat(64))]], body: { kind: 'text', sample: BODY } };
  correlate(t, [rec, t]);
  assert.equal(buildConfig([rec, t]).integrity.length, 0);
});

// ---- 0.10.0: a signed timestamp / nonce in a field of its own is regenerated per request ----
function fieldCase(fields, inputOf) {
  const recs = [];
  for (const f of fields) {
    const input = inputOf(f);
    const sig = hmacHex(input);
    const rec = { lib: 'cryptojs', op: 'hmac', alg: { name: 'SHA256' }, key: { encoding: 'cryptojs', value: KEY },
      input: { encoding: 'utf8', value: input }, output: { encoding: 'hex', value: sig } };
    const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay',
      headers: [['X-Sign', sig], ...Object.entries(f)], body: { kind: 'text', sample: BODY } };
    recs.push(rec, t);
    correlate(t, recs);
  }
  const cfg = buildConfig(recs);
  cfg.scope = [{ host: 'shop.test', pathRegex: '.*' }];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-sig-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const loaded = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(loaded.error, undefined, JSON.stringify(loaded));
  const old = Object.entries(fields[0]);
  const res = eng.handle({ op: 'encryptRequest', host: 'shop.test', port: 443, request: { headers: [['X-Sign', 'old'], ...old], body: BODY, path: '/api/pay' } });
  assert.ok(res.applied.every((a) => a.ok), JSON.stringify(res.applied));
  const h = Object.fromEntries(res.request.headers);
  return { cfg, h };
}

test('a signed X-Ts header (ms) gets a timestamp rule before the hmac', () => {
  const now = Date.now();
  const { cfg, h } = fieldCase([{ 'X-Ts': String(now - 60000) }], (f) => BODY + '|' + f['X-Ts']);
  const ts = cfg.integrity.find((r) => r.type === 'timestamp');
  assert.deepEqual(JSON.parse(JSON.stringify(ts)), { type: 'timestamp', format: 'ms', target: { in: 'header', name: 'X-Ts' } });
  assert.ok(cfg.integrity.indexOf(ts) < cfg.integrity.findIndex((r) => r.type === 'hmac'));
  assert.ok(Number(h['X-Ts']) >= now, 'fresh timestamp');
  assert.equal(h['X-Sign'], hmacHex(BODY + '|' + h['X-Ts']));
});

test('a signed nonce that differs per request gets a nonce rule of the same shape', () => {
  const n1 = crypto.randomBytes(16).toString('hex'), n2 = crypto.randomBytes(16).toString('hex');
  const { cfg, h } = fieldCase([{ 'X-Nonce': n1 }, { 'X-Nonce': n2 }], (f) => f['X-Nonce'] + ':' + BODY);
  const nonce = cfg.integrity.find((r) => r.type === 'nonce');
  assert.deepEqual(JSON.parse(JSON.stringify(nonce)), { type: 'nonce', bytes: 16, encoding: 'hex', target: { in: 'header', name: 'X-Nonce' } });
  assert.match(h['X-Nonce'], /^[0-9a-f]{32}$/);
  assert.notEqual(h['X-Nonce'], n1);
  assert.equal(h['X-Sign'], hmacHex(h['X-Nonce'] + ':' + BODY));
});

test('a UUID request id seen once is a nonce by its name; a fixed client id is not', () => {
  const id = crypto.randomUUID();
  const { cfg, h } = fieldCase([{ 'X-Request-Id': id, 'X-Client': 'web-app-01' }], (f) => f['X-Request-Id'] + f['X-Client'] + BODY);
  const nonce = cfg.integrity.filter((r) => r.type === 'nonce');
  assert.equal(nonce.length, 1);
  assert.equal(nonce[0].encoding, 'uuid');
  assert.match(h['X-Request-Id'], /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(h['X-Client'], 'web-app-01');
});

test('a signed field that carries ciphertext is never treated as a nonce', () => {
  const recs = [];
  for (const ct of ['U2FsdGVkX19hYmNkZWZnaGlqa2xtbm9wcXJzdHV2', 'U2FsdGVkX19xd2VydHl1aW9wYXNkZmdoamtsenhj']) { // leakcheck:allow
    const enc = { lib: 'cryptojs', op: 'encrypt', alg: { name: 'AES' }, padding: 'Pkcs7', key: { encoding: 'cryptojs', value: '00'.repeat(16) },
      iv: { encoding: 'cryptojs', value: '11'.repeat(16) }, input: { encoding: 'utf8', value: 'p' }, output: { encoding: 'base64', value: ct } };
    const mac = { lib: 'cryptojs', op: 'hmac', alg: { name: 'SHA256' }, key: { encoding: 'cryptojs', value: KEY },
      input: { encoding: 'utf8', value: ct }, output: { encoding: 'hex', value: hmacHex(ct) } };
    const t = { lib: 'transport', op: 'fetch', url: 'https://shop.test/api/pay', headers: [['X-Sign', hmacHex(ct)]],
      body: { kind: 'json', fields: [{ path: '$.data', value: ct }], raw: JSON.stringify({ data: ct }) } };
    recs.push(enc, mac, t);
    correlate(t, recs);
  }
  const cfg = buildConfig(recs);
  assert.deepEqual(JSON.parse(JSON.stringify(cfg.integrity.map((r) => r.type))), ['hmac']);
  assert.equal(cfg.integrity[0].input, '{json:$.data}');
});
