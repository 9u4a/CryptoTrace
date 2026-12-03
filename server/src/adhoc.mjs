// Workbench: one-off encrypt / decrypt / digest / verify with a cipher typed into Burp, no config loaded.
// For keys found by hand (an app, a WebView, a script read offline). Only the built-in ciphers: custom
// modules, the browser oracle and cipher identification stay behind a config file (they run code or reach
// the browser).
import crypto from 'node:crypto';
import { toBytes, fromBytes } from './encoding.mjs';
import { symmetricCipher, rsaCipher, opensslPassphraseCipher } from './cipher.mjs';
import { deriveKey } from './kdf.mjs';
import { digestReadings } from './integrity.mjs';

const MAX_VALUE = 1 << 20; // 1 MiB of input text

function keyBytes(key) {
  if (!key || key.value == null || key.value === '') throw new Error('key is empty');
  return toBytes(String(key.value), key.encoding || 'utf8');
}

function buildCipher(spec, key) {
  if (!spec || typeof spec !== 'object' || !spec.alg) throw new Error('cipher needs "alg"');
  for (const f of ['custom', 'oracle', 'identify', 'ecdh']) {
    if (spec[f]) throw new Error(`"${f}" ciphers are not available in the Workbench: put them in a config file`);
  }
  if (String(spec.alg).toLowerCase() === 'rsa') {
    const pem = Buffer.from(String((key && key.value) || ''), 'utf8');
    if (!pem.length) throw new Error('RSA needs a PEM (or JWK) key');
    const isPrivate = /PRIVATE KEY|"d"\s*:/.test(pem.toString('utf8'));
    return rsaCipher(spec, isPrivate ? null : pem, isPrivate ? pem : null);
  }
  const k = keyBytes(key);
  if (spec.kdf === 'openssl-md5') return opensslPassphraseCipher(spec, k);
  return symmetricCipher(spec, spec.kdf ? deriveKey(spec, k) : k);
}

// "sha256=<sig>", "t=<ts>,v1=<sig>" or the bare signature. The "t=..,v1=" form signs "<ts>.<payload>".
function splitSignature(sig) {
  const s = String(sig || '').trim();
  const parts = {};
  for (const p of s.split(/[,;]\s*/)) {
    const i = p.indexOf('=');
    if (i > 0) parts[p.slice(0, i).trim()] = p.slice(i + 1);
  }
  if (parts.v1 != null) return { sig: parts.v1, ts: parts.t ?? null, form: 't=..,v1=' };
  const m = s.match(/^(sha\d+|md5|hmac-sha\d+)[=:](.+)$/i);
  if (m) return { sig: m[2], ts: null, form: `${m[1]}=` };
  return { sig: s, ts: null, form: null };
}

function digest(alg, key, text) {
  const a = String(alg || 'sha256').toLowerCase();
  return key ? crypto.createHmac(a, key).update(text, 'utf8').digest() : crypto.createHash(a).update(text, 'utf8').digest();
}

/**
 * args: { action, value, cipher?, key?: {value, encoding}, alg?, outEncoding?, signature?, iv? }
 *   encrypt / decrypt  cipher spec as in a config (alg, padding, iv, kdf, kdfParams, inEncoding, outEncoding).
 *                      An IV kept in another field: give it as `iv` to decrypt; encrypt returns the fresh one.
 *   hmac / hash        alg (sha256 ...), outEncoding (hex, hex-upper, base64, base64url); hash takes no key.
 *   verify             the HMAC (hash without a key) of value against `signature`, in any of the encodings
 *                      and the "sha256=" / "t=..,v1=" forms. -> { matched, computed, encoding, note }
 */
export function adhoc(args = {}) {
  const value = String(args.value ?? '');
  if (value.length > MAX_VALUE) throw new Error('input is larger than 1 MiB');
  switch (args.action) {
    case 'encrypt': {
      let iv;
      const out = buildCipher(args.cipher, args.key).encrypt(value, { setIv: (x) => { iv = x; } });
      return iv === undefined ? { value: out } : { value: out, iv };
    }
    case 'decrypt':
      return { value: buildCipher(args.cipher, args.key).decrypt(value, { getIv: () => args.iv }) };
    case 'hmac':
    case 'hash': {
      const key = args.action === 'hmac' ? keyBytes(args.key) : null;
      return { value: fromBytes(digest(args.alg, key, value), args.outEncoding || 'hex') };
    }
    case 'verify': {
      const key = args.key && args.key.value ? keyBytes(args.key) : null;
      const kind = key ? 'HMAC' : 'hash';
      const alg = args.alg || 'sha256';
      const { sig, ts, form } = splitSignature(args.signature);
      const seen = digestReadings(sig);
      if (!seen.length) throw new Error('signature is not hex / base64 / base64url');
      const inputs = ts != null ? [[`${ts}.${value}`, `"${ts}." + input`], [value, 'the input']] : [[value, 'the input']];
      for (const [text, label] of inputs) {
        const d = digest(alg, key, text);
        const hit = seen.find((r) => r.bytes.length === d.length && crypto.timingSafeEqual(r.bytes, d));
        if (hit) {
          const notes = [`${kind} ${alg} over ${label}`, `written as ${hit.encoding}`];
          if (form) notes.push(`form ${form}`);
          return { matched: true, computed: fromBytes(d, hit.encoding), encoding: hit.encoding, note: notes.join(', ') };
        }
      }
      const d = digest(alg, key, inputs[0][0]);
      const enc = seen[0].encoding;
      const lenNote = seen.every((r) => r.bytes.length !== d.length) ? ` (signature is ${seen[0].bytes.length} bytes, ${alg} gives ${d.length}: another alg?)` : '';
      return { matched: false, computed: fromBytes(d, enc), encoding: enc, note: `no match: key, alg or signed text differs${lenNote}` };
    }
    default:
      throw new Error(`unknown action "${args.action}" (encrypt, decrypt, hmac, hash, verify)`);
  }
}
