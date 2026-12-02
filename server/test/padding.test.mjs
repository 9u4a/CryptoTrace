// Padding schemes (cipher.mjs) checked against the vendored CryptoJS 4.2.0, which implements every one of them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { symmetricCipher, normalizePadding } from '../src/cipher.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CryptoJS = createRequire(import.meta.url)(path.join(HERE, '../../samples/public/vendor/crypto-js-4.2.0.js'));

const KEY16 = Buffer.from('ct-pad-test-key1', 'utf8');
const KEY24 = Buffer.from('ct-pad-test-key-3des-024', 'utf8');
const IV16 = Buffer.from('ct-pad-test-iv16', 'utf8');
const IV8 = Buffer.from('ct-iv-08', 'utf8');
const wa = (b) => CryptoJS.enc.Hex.parse(b.toString('hex'));

const CASES = [
  ['zero', 'ZeroPadding'], ['ansix923', 'AnsiX923'], ['iso7816', 'Iso97971'], ['iso10126', 'Iso10126'], ['none', 'NoPadding'],
];

for (const [ours, theirs] of CASES) {
  for (const [alg, algo, key, iv] of [['aes-128-cbc', 'AES', KEY16, IV16], ['des-ede3-cbc', 'TripleDES', KEY24, IV8]]) {
    test(`${ours} matches CryptoJS ${theirs} (${alg})`, () => {
      const block = alg.startsWith('aes') ? 16 : 8;
      for (const len of [0, 1, block - 1, block, block + 3, 2 * block]) {
        if (ours === 'none' && len % block) continue;
        if (ours === 'zero' && len === 0) continue; // zero padding of "" is "" (nothing to encrypt)
        const plain = 'p'.repeat(len);
        const c = symmetricCipher({ alg, padding: ours, iv: { value: iv.toString('hex'), encoding: 'hex' } }, key);
        const theirsCt = CryptoJS[algo].encrypt(plain, wa(key), { iv: wa(iv), padding: CryptoJS.pad[theirs] }).toString();
        // Decrypt what CryptoJS made, and let CryptoJS decrypt what we made.
        assert.equal(c.decrypt(theirsCt), plain, `decrypt len ${len}`);
        const oursCt = c.encrypt(plain);
        if (ours !== 'iso10126') assert.equal(oursCt, theirsCt, `encrypt len ${len}`);
        const back = CryptoJS[algo].decrypt(oursCt, wa(key), { iv: wa(iv), padding: CryptoJS.pad[theirs] });
        assert.equal(back.toString(CryptoJS.enc.Utf8), plain, `CryptoJS decrypt len ${len}`);
      }
    });
  }
}

test('stream modes are never padded', () => {
  const c = symmetricCipher({ alg: 'aes-128-ctr', padding: 'ansix923', iv: { value: IV16.toString('hex'), encoding: 'hex' } }, KEY16);
  const ct = c.encrypt('abc');
  assert.equal(Buffer.from(ct, 'base64').length, 3);
  assert.equal(c.decrypt(ct), 'abc');
});

test('bad padding fails instead of returning garbage', () => {
  const none = symmetricCipher({ alg: 'aes-128-cbc', padding: 'none', iv: { value: IV16.toString('hex'), encoding: 'hex' } }, KEY16);
  const ct = none.encrypt('x'.repeat(15) + '\u0000'); // last byte 0: invalid for X9.23 / 10126 / 7816
  for (const p of ['ansix923', 'iso10126', 'iso7816']) {
    const c = symmetricCipher({ alg: 'aes-128-cbc', padding: p, iv: { value: IV16.toString('hex'), encoding: 'hex' } }, KEY16);
    assert.throws(() => c.decrypt(ct), /bad decrypt/);
  }
});

test('padding aliases', () => {
  assert.equal(normalizePadding('PKCS5Padding'), 'pkcs7');
  assert.equal(normalizePadding('Iso97971'), 'iso7816');
  assert.equal(normalizePadding('ANSI-X923'), 'ansix923');
  assert.equal(normalizePadding('NoPadding'), 'none');
  assert.equal(normalizePadding(undefined), 'pkcs7');
  assert.equal(normalizePadding('bogus'), null);
  assert.throws(() => symmetricCipher({ alg: 'aes-128-ecb', padding: 'bogus' }, KEY16), /unknown padding/);
});
