// Built-in ciphers: any OpenSSL block cipher Node exposes (AES/ARIA: cbc, ecb, ctr, gcm, ...) and RSA.
// A cipher turns a plaintext string into an encoded ciphertext string and back.
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { toBytes, fromBytes } from './encoding.mjs';
import { SEED_ALGS, createSeedCipher } from './seed.mjs';

const OPENSSL = new Set(crypto.getCiphers());

// Padding schemes. pkcs7 uses OpenSSL's own padding; the rest are applied here around an unpadded cipher.
//   zero      0x00 up to the block boundary (none when already aligned)
//   ansix923  0x00 ... n          (ANSI X9.23: always 1..block bytes, last byte = count)
//   iso10126  random ... n        (ISO 10126: same, random filler)
//   iso7816   0x80 0x00 ...       (ISO/IEC 7816-4 / ISO 9797-1 method 2: always at least the 0x80)
//   none      nothing (input must already be aligned)
export const PADDINGS = ['pkcs7', 'none', 'zero', 'ansix923', 'iso10126', 'iso7816'];
const PADDING_ALIASES = {
  pkcs7: 'pkcs7', pkcs5: 'pkcs7', pkcs7padding: 'pkcs7', pkcs5padding: 'pkcs7',
  none: 'none', nopadding: 'none', nopad: 'none',
  zero: 'zero', zeros: 'zero', zeropadding: 'zero', nullpadding: 'zero',
  ansix923: 'ansix923', x923: 'ansix923', ansix923padding: 'ansix923',
  iso10126: 'iso10126', iso10126padding: 'iso10126',
  iso7816: 'iso7816', iso78164: 'iso7816', iso97971: 'iso7816', iso7816padding: 'iso7816', iso97971padding: 'iso7816',
};

/** Canonical padding name for a library spelling ("PKCS5Padding", "Iso97971", "ansi-x923", ...), or null. */
export function normalizePadding(name) {
  if (name == null || name === '') return 'pkcs7';
  return PADDING_ALIASES[String(name).toLowerCase().replace(/[\s_#\-]/g, '')] || null;
}

function pad(buf, padding, block) {
  if (padding === 'none' || padding === 'pkcs7' || block <= 1) return buf;
  if (padding === 'zero') {
    return Buffer.concat([buf, Buffer.alloc((block - (buf.length % block)) % block)]);
  }
  if (padding === 'iso7816') {
    const n = block - (buf.length % block); // 1..block, room for the 0x80
    const tail = Buffer.alloc(n);
    tail[0] = 0x80;
    return Buffer.concat([buf, tail]);
  }
  const n = block - (buf.length % block); // ansix923 / iso10126: 1..block
  const tail = padding === 'iso10126' ? crypto.randomBytes(n) : Buffer.alloc(n);
  tail[n - 1] = n;
  return Buffer.concat([buf, tail]);
}

function unpad(buf, padding, block) {
  if (padding === 'none' || padding === 'pkcs7' || block <= 1) return buf;
  if (padding === 'zero') {
    let end = buf.length;
    while (end > 0 && buf[end - 1] === 0) end--;
    return buf.subarray(0, end);
  }
  if (padding === 'iso7816') {
    let end = buf.length;
    while (end > 0 && buf[end - 1] === 0) end--;
    if (end === 0 || buf[end - 1] !== 0x80 || buf.length - end >= block) throw new Error('bad decrypt (ISO 7816-4 padding)');
    return buf.subarray(0, end - 1);
  }
  const n = buf.length ? buf[buf.length - 1] : 0;
  if (n < 1 || n > block || n > buf.length) throw new Error(`bad decrypt (${padding === 'ansix923' ? 'ANSI X9.23' : 'ISO 10126'} padding)`);
  if (padding === 'ansix923' && !buf.subarray(buf.length - n, buf.length - 1).every((b) => b === 0)) {
    throw new Error('bad decrypt (ANSI X9.23 padding)');
  }
  return buf.subarray(0, buf.length - n);
}

// Compression applied to the plaintext before encryption (pako / CompressionStream on the page):
// encrypt = cipher(compress(bytes)), decrypt = decompress(decipher(...)). Output is capped (no zip bomb).
export const COMPRESSIONS = ['gzip', 'deflate', 'deflate-raw'];
const MAX_INFLATE = 8 * 1024 * 1024;
export function compressor(kind) {
  if (kind == null) return { pack: (b) => b, unpack: (b) => b };
  const opt = { maxOutputLength: MAX_INFLATE };
  if (kind === 'gzip') return { pack: (b) => zlib.gzipSync(b), unpack: (b) => zlib.gunzipSync(b, opt) };
  if (kind === 'deflate') return { pack: (b) => zlib.deflateSync(b), unpack: (b) => zlib.inflateSync(b, opt) };
  if (kind === 'deflate-raw') return { pack: (b) => zlib.deflateRawSync(b), unpack: (b) => zlib.inflateRawSync(b, opt) };
  throw new Error(`unknown compress "${kind}" (use ${COMPRESSIONS.join(', ')})`);
}

/** Cipher block size in bytes (1 = stream / CTR / CFB / OFB / AEAD: never padded). */
function blockSizeOf(alg, seed) {
  if (seed) return alg === 'seed-cbc' || alg === 'seed-ecb' ? 16 : 1;
  const info = crypto.getCipherInfo(alg);
  return info && info.blockSize ? info.blockSize : 1;
}

/**
 * Build a symmetric cipher.
 * spec: { alg, iv?: {value, encoding} | {from:"prefix", length} | {from:"field", in, path|name, encoding?, length?},
 *         padding?: pkcs7|none|zero|ansix923|iso10126|iso7816 (aliases such as pkcs5 / Iso97971 accepted),
 *         tag?: {length}, aad?: {value, encoding}, inEncoding?, outEncoding? }
 * keyBytes: Buffer
 */
export function symmetricCipher(spec, keyBytes) {
  const alg = spec.alg.toLowerCase();
  const seed = SEED_ALGS.has(alg); // built in (seed.mjs): Node's OpenSSL has no SEED
  if (!seed && !OPENSSL.has(alg)) throw new Error(`cipher "${alg}" not available in this Node/OpenSSL build`);
  const createC = seed ? (a, k, iv) => createSeedCipher(a, k, iv, false) : crypto.createCipheriv;
  const createD = seed ? (a, k, iv) => createSeedCipher(a, k, iv, true) : crypto.createDecipheriv;
  // AEAD = authenticated: append a tag on encrypt, verify it on decrypt. GCM and ChaCha20-Poly1305
  // share the same Node API (getAuthTag/setAuthTag, authTagLength, 12-byte nonce, no padding).
  const isAead = alg.endsWith('-gcm') || alg === 'chacha20-poly1305';
  const isEcb = alg.endsWith('-ecb');
  const padding = normalizePadding(spec.padding);
  if (!padding) throw new Error(`unknown padding "${spec.padding}" (use one of ${PADDINGS.join(', ')})`);
  const block = isAead ? 1 : blockSizeOf(alg, seed);
  const inEnc = spec.inEncoding || 'utf8';
  const outEnc = spec.outEncoding || 'base64';
  const tagLen = spec.tag?.length ?? 16;
  const ivPrefix = spec.iv?.from === 'prefix';
  // IV carried in another field of the same message (e.g. {iv, ct} JSON or an X-IV header): read from
  // ctx.getIv() on decrypt; on encrypt a fresh IV is generated and written back through ctx.setIv().
  const ivField = spec.iv?.from === 'field';
  const ivEnc = ivField ? spec.iv.encoding || 'base64' : null;
  if (ivField) {
    const loc = spec.iv;
    if (!['json', 'header', 'query', 'form'].includes(loc.in)) throw new Error(`iv.from "field": "in" must be json/header/query/form, got "${loc.in}"`);
    if (loc.in === 'json' ? !loc.path : !loc.name) throw new Error(`iv.from "field": in:${loc.in} needs "${loc.in === 'json' ? 'path' : 'name'}"`);
  }
  const ivLen = ivPrefix || ivField ? spec.iv.length ?? (isAead ? 12 : 16) : 0;
  const staticIv = !isEcb && !ivPrefix && !ivField ? (spec.iv ? toBytes(spec.iv.value, spec.iv.encoding) : null) : null;
  if (!isEcb && !ivPrefix && !ivField && !staticIv) throw new Error(`${alg} needs "iv"`);
  const fieldIv = (ctx) => {
    const v = ctx && typeof ctx.getIv === 'function' ? ctx.getIv() : undefined;
    if (v == null || v === '') throw new Error('iv is read from another field of the message, which is not available here');
    return toBytes(String(v), ivEnc);
  };
  const aad = spec.aad ? toBytes(spec.aad.value, spec.aad.encoding) : null;
  const usePadding = !isAead && !alg.includes('-ctr') && padding === 'pkcs7';
  const zip = compressor(spec.compress);

  return {
    deterministic: !ivPrefix && !ivField,
    ivField: ivField ? spec.iv : null,
    encrypt(plain, ctx) {
      if (ivField && !(ctx && typeof ctx.setIv === 'function')) throw new Error('iv is written to another field of the message, which is not available here');
      const iv = ivPrefix || ivField ? crypto.randomBytes(ivLen) : staticIv;
      if (ivField) ctx.setIv(fromBytes(iv, ivEnc));
      const c = createC(alg, keyBytes, isEcb ? null : iv, isAead ? { authTagLength: tagLen } : undefined);
      c.setAutoPadding(usePadding);
      if (aad) c.setAAD(aad);
      const body = Buffer.concat([c.update(pad(zip.pack(toBytes(plain, inEnc)), padding, block)), c.final()]);
      const parts = [ivPrefix ? iv : null, body, isAead ? c.getAuthTag() : null].filter(Boolean);
      return fromBytes(Buffer.concat(parts), outEnc);
    },
    decrypt(text, ctx) {
      let raw = toBytes(text.trim(), outEnc);
      let iv = ivField ? fieldIv(ctx) : staticIv;
      if (ivPrefix) {
        iv = raw.subarray(0, ivLen);
        raw = raw.subarray(ivLen);
      }
      const d = createD(alg, keyBytes, isEcb ? null : iv, isAead ? { authTagLength: tagLen } : undefined);
      d.setAutoPadding(usePadding);
      if (aad) d.setAAD(aad);
      if (isAead) {
        d.setAuthTag(raw.subarray(raw.length - tagLen));
        raw = raw.subarray(0, raw.length - tagLen);
      }
      const out = Buffer.concat([d.update(raw), d.final()]);
      return fromBytes(zip.unpack(unpad(out, padding, block)), inEnc);
    },
  };
}

// OpenSSL EVP_BytesToKey (MD5) — how CryptoJS derives key+IV from a string passphrase.
function evpBytesToKey(passphrase, salt, keyLen, ivLen) {
  let data = Buffer.alloc(0);
  let prev = Buffer.alloc(0);
  while (data.length < keyLen + ivLen) {
    prev = crypto.createHash('md5').update(Buffer.concat([prev, passphrase, salt])).digest();
    data = Buffer.concat([data, prev]);
  }
  return { key: data.subarray(0, keyLen), iv: data.subarray(keyLen, keyLen + ivLen) };
}

/**
 * CryptoJS passphrase mode: `CryptoJS.AES.encrypt(plain, "string")`.
 * Output is base64("Salted__" + salt[8] + ciphertext); key+IV come from the passphrase
 * and salt via EVP_BytesToKey(MD5). spec: { alg: aes-256-cbc, kdf: "openssl-md5" }.
 * passBytes: the passphrase (utf8 bytes).
 */
export function opensslPassphraseCipher(spec, passBytes) {
  const alg = (spec.alg || 'aes-256-cbc').toLowerCase();
  if (!OPENSSL.has(alg)) throw new Error(`cipher "${alg}" not available in this Node/OpenSSL build`);
  const keyLen = Number((alg.match(/-(\d+)-/) || [])[1] || 256) / 8;
  const ivLen = 16;
  const inEnc = spec.inEncoding || 'utf8';
  const outEnc = spec.outEncoding || 'base64';
  const MAGIC = Buffer.from('Salted__', 'binary');
  const zip = compressor(spec.compress);
  return {
    deterministic: false, // random salt each time
    encrypt(plain) {
      const salt = crypto.randomBytes(8);
      const { key, iv } = evpBytesToKey(passBytes, salt, keyLen, ivLen);
      const c = crypto.createCipheriv(alg, key, iv);
      const body = Buffer.concat([c.update(zip.pack(toBytes(plain, inEnc))), c.final()]);
      return fromBytes(Buffer.concat([MAGIC, salt, body]), outEnc);
    },
    decrypt(text) {
      const raw = toBytes(text.trim(), outEnc);
      if (!raw.subarray(0, 8).equals(MAGIC)) throw new Error('not an OpenSSL "Salted__" blob (passphrase mode expected)');
      const salt = raw.subarray(8, 16);
      const { key, iv } = evpBytesToKey(passBytes, salt, keyLen, ivLen);
      const d = crypto.createDecipheriv(alg, key, iv);
      return fromBytes(zip.unpack(Buffer.concat([d.update(raw.subarray(16)), d.final()])), inEnc);
    },
  };
}

/**
 * Sign bytes with a private key (for an integrity "sign" rule). Covers RSA (PSS or PKCS1),
 * ECDSA, and EdDSA. `alg` is a hash name ('sha256') or null for Ed25519/Ed448.
 * privKeyBytes: Buffer of PEM text or DER pkcs8. Returns a Buffer signature.
 */
export function signData(alg, privKeyBytes, data, { padding, saltLength } = {}) {
  const key = asKeyObject(privKeyBytes, 'private');
  const opts = { key };
  if (padding === 'pss') {
    opts.padding = crypto.constants.RSA_PKCS1_PSS_PADDING;
    if (saltLength != null) opts.saltLength = saltLength;
  } else if (padding === 'pkcs1') {
    opts.padding = crypto.constants.RSA_PKCS1_PADDING;
  }
  return crypto.sign(alg || null, Buffer.from(data), opts);
}

/**
 * ECDH shared secret: our private scalar + the peer's public point -> raw shared bytes.
 * Used to turn an EC key agreement into a symmetric key (optionally through a KDF). `curve` is a
 * Node/OpenSSL curve name (prime256v1, secp256k1, secp384r1, ...). privBytes = raw private scalar,
 * peerPubBytes = the peer's public point (uncompressed 0x04... or compressed).
 */
export function ecdhShared(curve, privBytes, peerPubBytes) {
  const ecdh = crypto.createECDH(curve);
  ecdh.setPrivateKey(Buffer.from(privBytes));
  return ecdh.computeSecret(Buffer.from(peerPubBytes));
}

function asKeyObject(bytesOrPem, kind) {
  const s = bytesOrPem.toString('utf8');
  if (s.includes('-----BEGIN')) return kind === 'public' ? crypto.createPublicKey(s) : crypto.createPrivateKey(s);
  if (s.trimStart().startsWith('{')) { // JWK, as WebCrypto importKey("jwk") hands it over
    const key = JSON.parse(s);
    return kind === 'public' ? crypto.createPublicKey({ key, format: 'jwk' }) : crypto.createPrivateKey({ key, format: 'jwk' });
  }
  return kind === 'public'
    ? crypto.createPublicKey({ key: bytesOrPem, format: 'der', type: 'spki' })
    : crypto.createPrivateKey({ key: bytesOrPem, format: 'der', type: 'pkcs8' });
}

/**
 * RSA cipher. spec: { alg:"rsa", padding: oaep|pkcs1, oaepHash?: sha1|sha256, inEncoding?, outEncoding? }
 * publicKey/privateKey: Buffer (DER spki/pkcs8) or PEM text bytes; privateKey optional.
 */
export function rsaCipher(spec, publicKey, privateKey) {
  const padding = spec.padding === 'pkcs1' ? crypto.constants.RSA_PKCS1_PADDING : crypto.constants.RSA_PKCS1_OAEP_PADDING;
  const oaepHash = spec.oaepHash || 'sha1';
  const inEnc = spec.inEncoding || 'utf8';
  const outEnc = spec.outEncoding || 'base64';
  const priv = privateKey ? asKeyObject(privateKey, 'private') : null;
  // the public half is part of an RSA private key, so a private key alone also encrypts
  const pub = publicKey ? asKeyObject(publicKey, 'public') : priv ? crypto.createPublicKey(priv) : null;
  return {
    deterministic: false,
    canDecrypt: !!priv, // public key only: the field can be re-encrypted but never shown as plaintext
    encrypt(plain) {
      if (!pub) throw new Error('RSA encrypt needs a public key');
      return fromBytes(crypto.publicEncrypt({ key: pub, padding, oaepHash }, toBytes(plain, inEnc)), outEnc);
    },
    decrypt(text) {
      if (!priv) throw new Error('RSA decrypt needs a private key (usually only the server has it)');
      return fromBytes(crypto.privateDecrypt({ key: priv, padding, oaepHash }, toBytes(text.trim(), outEnc)), inEnc);
    },
  };
}
