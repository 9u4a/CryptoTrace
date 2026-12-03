// JWT as a "cipher": a token the page signs itself (HS* with a captured key, or RS/PS/ES/EdDSA with a private
// key) is shown as editable JSON and signed again on send.
//   decrypt("Bearer xxx.yyy.zzz") -> {"header":{...},"payload":{...},"ct-jwt":{original, prefix?, claims?}}
//   encrypt(that JSON)            -> "Bearer " + new token
// Unchanged header and payload give the original token back byte for byte (its signature kept). A changed
// token is signed with the configured key; without one the request is blocked, never sent with alg "none" or
// a stale signature.
import crypto from 'node:crypto';

const TOKEN = /^([\s\S]*?)([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)(\s*)$/;
const HS = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' };
const ASYM = {
  RS256: ['sha256', null], RS384: ['sha384', null], RS512: ['sha512', null],
  PS256: ['sha256', 'pss'], PS384: ['sha384', 'pss'], PS512: ['sha512', 'pss'],
  ES256: ['sha256', 'ec'], ES384: ['sha384', 'ec'], ES512: ['sha512', 'ec'],
  EdDSA: [null, null],
};
export const JWT_ALGS = [...Object.keys(HS), ...Object.keys(ASYM)];

const b64uJson = (seg) => JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'));
const jsonB64u = (v) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');

/** exp / nbf / iat read against now (no clock skew): one line for the Decrypted view. */
export function claimTiming(payload, now = Date.now()) {
  if (!payload || typeof payload !== 'object') return null;
  const at = (s) => new Date(Number(s) * 1000).toISOString().replace('.000Z', 'Z');
  const parts = [];
  if (typeof payload.exp === 'number') parts.push(`exp ${at(payload.exp)} (${payload.exp * 1000 <= now ? 'EXPIRED' : 'valid'})`);
  if (typeof payload.nbf === 'number') parts.push(`nbf ${at(payload.nbf)}${payload.nbf * 1000 > now ? ' (NOT YET VALID)' : ''}`);
  if (typeof payload.iat === 'number') parts.push(`iat ${at(payload.iat)}`);
  return parts.length ? parts.join(', ') : null;
}

function asKey(bytes) {
  const s = bytes.toString('utf8');
  if (s.includes('-----BEGIN')) return crypto.createPrivateKey(s);
  if (s.trimStart().startsWith('{')) return crypto.createPrivateKey({ key: JSON.parse(s), format: 'jwk' });
  return crypto.createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' });
}

/**
 * spec: { jwt: true | { alg? } }. hmacKey: Buffer (HS*), privateKey: Buffer (PEM / JWK / DER pkcs8), either optional.
 * spec.jwt.alg, when set, must match the token's header alg (a guard against signing with the wrong key type).
 */
export function jwtCipher(spec, hmacKey, privateKey) {
  const want = spec.jwt && typeof spec.jwt === 'object' ? spec.jwt.alg : null;
  if (want && !JWT_ALGS.includes(want)) throw new Error(`jwt.alg "${want}" unknown (${JWT_ALGS.join(', ')})`);
  const priv = privateKey ? asKey(privateKey) : null;

  function sign(alg, input) {
    if (want && alg !== want) throw new Error(`token alg ${alg} differs from the configured ${want}`);
    if (HS[alg]) {
      if (!hmacKey) throw new Error(`no HMAC key to sign a changed ${alg} token (the request is blocked)`);
      return crypto.createHmac(HS[alg], hmacKey).update(input).digest('base64url');
    }
    const a = ASYM[alg];
    if (a) {
      if (!priv) throw new Error(`no private key to sign a changed ${alg} token (the request is blocked)`);
      const opts = { key: priv };
      if (a[1] === 'pss') { opts.padding = crypto.constants.RSA_PKCS1_PSS_PADDING; opts.saltLength = crypto.constants.RSA_PSS_SALTLEN_DIGEST; }
      if (a[1] === 'ec') opts.dsaEncoding = 'ieee-p1363';
      return crypto.sign(a[0], Buffer.from(input), opts).toString('base64url');
    }
    throw new Error(`cannot sign alg "${alg}" (changing a token to "none" is not done)`);
  }

  return {
    deterministic: true,
    decrypt(text) {
      const m = String(text).match(TOKEN);
      if (!m) throw new Error('not a JWT (three base64url parts)');
      const [h, p] = m[2].split('.');
      const header = b64uJson(h);
      const payload = b64uJson(p);
      const meta = { original: m[2] };
      if (m[1]) meta.prefix = m[1];
      if (m[3]) meta.suffix = m[3];
      const timing = claimTiming(payload);
      if (timing) meta.claims = timing;
      return JSON.stringify({ header, payload, 'ct-jwt': meta });
    },
    encrypt(text) {
      const v = typeof text === 'string' ? JSON.parse(text) : text;
      if (!v || typeof v !== 'object' || !v.header || v.payload === undefined) throw new Error('JWT view needs "header" and "payload"');
      const meta = v['ct-jwt'] || {};
      const wrap = (tok) => `${meta.prefix || ''}${tok}${meta.suffix || ''}`;
      if (meta.original) {
        const [h, p] = String(meta.original).split('.');
        try {
          if (JSON.stringify(b64uJson(h)) === JSON.stringify(v.header) && JSON.stringify(b64uJson(p)) === JSON.stringify(v.payload)) return wrap(meta.original);
        } catch (_) { /* an unreadable original: sign anew */ }
      }
      const input = `${jsonB64u(v.header)}.${jsonB64u(v.payload)}`;
      return wrap(`${input}.${sign(String(v.header.alg || ''), input)}`);
    },
  };
}
