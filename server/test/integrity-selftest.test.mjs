// Load-time integrity selftest: a captured {input, output} pair checks key, alg and output encoding.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createEngine } from '../src/engine.mjs';

const KEY_TEXT = 'deadbeefcafef00d1234'; // a text key that looks like hex (made up)
const INPUT = '{"q":1}';

function load(rule, vector, keyEncoding) {
  const cfg = {
    schemaVersion: 1, profile: 'its', scope: [{ host: 'api.test', pathRegex: '.*' }],
    keys: { hk: { source: 'static', value: KEY_TEXT, encoding: keyEncoding } }, ciphers: {},
    apply: { request: [], response: [] },
    integrity: [{ type: 'hmac', alg: 'sha256', key: 'hk', input: '{body}', target: { in: 'header', name: 'X-Sig' }, ...rule }],
    selftest: [{ integrity: 0, input: INPUT, ...vector }],
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ct-its-'));
  const file = path.join(dir, 'c.json');
  fs.writeFileSync(file, JSON.stringify(cfg));
  const eng = createEngine();
  const res = eng.handle({ op: 'load', files: [file] }).results[0];
  fs.rmSync(dir, { recursive: true, force: true });
  return { eng, res };
}
const sign = (eng) => eng.handle({ op: 'encryptRequest', host: 'api.test', port: 443, request: { headers: [], body: INPUT, path: '/x' } })
  .request.headers.find(([n]) => n === 'X-Sig')[1];
const mac = (key) => crypto.createHmac('sha256', key).update(INPUT);

test('matching key and encoding: ok, no note', () => {
  const { res } = load({ outEncoding: 'hex' }, { output: mac(Buffer.from(KEY_TEXT, 'utf8')).digest('hex') }, 'utf8');
  assert.deepEqual(res.selftest, [{ cipher: 'integrity#0', ok: true }]);
});

test('key guessed as hex but really text: fixed for the session with a note', () => {
  const want = mac(Buffer.from(KEY_TEXT, 'utf8')).digest('hex');
  const { eng, res } = load({ outEncoding: 'hex' }, { output: want }, 'hex');
  assert.equal(res.selftest[0].ok, true);
  assert.match(res.selftest[0].note, /only as utf8/);
  assert.equal(sign(eng), want);
});

test('output really base64: outEncoding follows the capture', () => {
  const want = mac(Buffer.from(KEY_TEXT, 'utf8')).digest('base64');
  const { eng, res } = load({ outEncoding: 'hex' }, { output: want }, 'utf8');
  assert.match(res.selftest[0].note, /hex -> base64/);
  assert.equal(sign(eng), want);
});

test('wrong key: fails at load', () => {
  const { res } = load({ outEncoding: 'hex' }, { output: mac('other-key').digest('hex') }, 'utf8');
  assert.equal(res.selftest[0].ok, false);
  assert.match(res.selftest[0].error, /does not give the captured output/);
});
