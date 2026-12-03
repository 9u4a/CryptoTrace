// One config file = one profile: scope + keys + ciphers + apply rules + selftest vectors.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { toBytes, ENCODINGS } from './encoding.mjs';
import { symmetricCipher, rsaCipher, opensslPassphraseCipher, ecdhShared } from './cipher.mjs';
import { deriveKey } from './kdf.mjs';
import { jwtCipher } from './jwt.mjs';
import { identifyCipher } from './identify.mjs';
import { loadCustomCipher, loadCustomSign } from './custom.mjs';
import { parsePath } from './jsonpath.mjs';
import { INTEGRITY_TYPES, digestReadings } from './integrity.mjs';

export const SCHEMA_VERSION = 1;
const LOCATIONS = ['json', 'body', 'header', 'query', 'form', 'multipart', 'cookie'];

function fail(file, msg) {
  throw new Error(`${path.basename(file)}: ${msg}`);
}

// Static keys resolve to bytes now; session keys stay empty until captured at runtime
// (op "key") and carry a capture rule so Burp knows which response holds the value.
function resolveKeys(file, keySpecs = {}) {
  const store = {}; // name -> Buffer (session keys appear here only once captured)
  const captures = [];
  for (const [name, k] of Object.entries(keySpecs)) {
    if (k.source === 'session') {
      const cap = k.capture || {};
      captures.push({
        keyName: name,
        urlRegex: cap.urlRegex || null,
        jsonPath: cap.jsonPath || null,
        regex: cap.regex || null,
        header: cap.header || null,
        encoding: k.encoding || 'utf8',
      });
      continue;
    }
    if (k.source && k.source !== 'static') fail(file, `key "${name}": unknown source "${k.source}"`);
    if (typeof k.value !== 'string') fail(file, `key "${name}": missing value`);
    store[name] = toBytes(k.value, k.encoding || 'utf8');
  }
  return { store, captures };
}

// A cipher whose session key hasn't arrived yet: valid to load and reference, but any
// transform through it reports a clear "not captured yet" error instead of crashing.
function pendingCipher(name, pendingKeys, keySpecs) {
  const waits = pendingKeys
    .map((k) => {
      const cap = (keySpecs[k] && keySpecs[k].capture) || {};
      return cap.urlRegex ? `${k} (from response ${cap.urlRegex})` : k;
    })
    .join(', ');
  const err = () => {
    throw new Error(`session key not captured yet: ${waits}`);
  };
  return { deterministic: false, pending: true, encrypt: err, decrypt: err };
}

// A cipher to be identified from captured calls (identify.mjs) that no candidate reproduced: the profile still
// loads; using this cipher reports why.
function unidentifiedCipher(reason) {
  const err = () => { throw new Error('cipher not identified: ' + reason); };
  return { deterministic: false, pending: true, unidentified: reason, encrypt: err, decrypt: err };
}

// L4 browser oracle: a cipher only the page can compute (custom code, keys we can't hold). Runs through
// env.session, which engine.handleAsync sets per request: an answer already fetched is used, otherwise the
// call is recorded as needed and fails for now -- handleAsync fetches the answers (Burp -> browser) and
// re-runs the request. Encrypt only unless the page's decrypt function is known (o.decryptFn): decrypt
// shows the field as ct-keep (message.mjs), like a public-key field.
function oracleCipher(name, o, env) {
  const call = (dir, value) => {
    const s = env && env.session;
    if (!s) throw new Error('oracle: needs the running crypto server and the browser (oracle on in Burp)');
    const key = dir + '\u0000' + value;
    if (s.cache.has(key)) {
      const r = s.cache.get(key);
      if (r.error) throw new Error('oracle: ' + r.error);
      return r.value;
    }
    s.need.set(key, { cipher: name, fn: dir === 'decrypt' ? o.decryptFn : o.fn, frame: o.frame || '', dir, value });
    throw new Error('oracle: waiting for the browser');
  };
  return { deterministic: false, oracle: o, canDecrypt: !!o.decryptFn, encrypt: (v) => call('encrypt', v), decrypt: (v) => call('decrypt', v) };
}

function buildCipher(file, name, spec, store, keySpecs, vectors = [], env = null) {
  if (spec.oracle && !spec.identify) {
    if (!spec.oracle.fn) fail(file, `cipher "${name}": oracle needs "fn"`);
    return oracleCipher(name, spec.oracle, env);
  }
  const pendingKeys = [];
  const keyOf = (ref) => {
    if (!ref) return null;
    if (ref in store) return store[ref];
    if (keySpecs[ref] && keySpecs[ref].source === 'session') {
      pendingKeys.push(ref);
      return null;
    }
    fail(file, `cipher "${name}": unknown key "${ref}"`);
  };
  if (spec.identify) {
    const found = identifyCipher(spec.identify, store, vectors.filter((v) => v.cipher === name));
    if (!found.cipher) return spec.oracle && spec.oracle.fn ? oracleCipher(name, spec.oracle, env) : unidentifiedCipher(found.reason);
    found.cipher.identified = { cipher: name, ...found.chosen };
    return found.cipher;
  }
  if (spec.custom) {
    const modPath = path.resolve(path.dirname(file), spec.custom);
    return loadCustomCipher(modPath, spec, store);
  }
  // A JWT the page signs: shown as {header, payload}, signed again on send (jwt.mjs). key = HMAC secret (HS*),
  // privateKey = RS/PS/ES/EdDSA key; neither is needed to view a token, only to send a changed one.
  if (spec.jwt) {
    const k = keyOf(spec.key);
    const pk = keyOf(spec.privateKey);
    if (pendingKeys.length) return pendingCipher(name, pendingKeys, keySpecs);
    try { return jwtCipher(spec, k, pk); } catch (e) { fail(file, `cipher "${name}": ${e.message}`); }
  }
  if (!spec.alg) fail(file, `cipher "${name}": needs "alg", "jwt" or "custom"`);
  if (spec.alg.toLowerCase() === 'rsa') {
    const pub = keyOf(spec.publicKey);
    const priv = keyOf(spec.privateKey);
    if (pendingKeys.length) return pendingCipher(name, pendingKeys, keySpecs);
    return rsaCipher(spec, pub, priv);
  }
  // EC key agreement: our private scalar + the peer's static public point -> symmetric key.
  // Covers the fixed-key ECDH case (both sides known); per-request ephemeral ECIES stays a custom
  // module (see docs/EXTENDING.md). spec.ecdh = { curve?, peerPublicKey }; spec.key = our scalar.
  if (spec.ecdh) {
    const priv = keyOf(spec.key);
    const peer = keyOf(spec.ecdh.peerPublicKey);
    if (pendingKeys.length) return pendingCipher(name, pendingKeys, keySpecs);
    if (!priv) fail(file, `cipher "${name}": ecdh needs "key" (our private scalar)`);
    if (!peer) fail(file, `cipher "${name}": ecdh needs "peerPublicKey"`);
    const shared = ecdhShared(spec.ecdh.curve || 'prime256v1', priv, peer);
    return symmetricCipher(spec, spec.kdf ? deriveKey(spec, shared) : shared);
  }
  const key = keyOf(spec.key);
  if (pendingKeys.length) return pendingCipher(name, pendingKeys, keySpecs);
  if (!key) fail(file, `cipher "${name}": needs "key"`);
  if (spec.kdf === 'openssl-md5') return opensslPassphraseCipher(spec, key); // CryptoJS passphrase mode
  if (spec.kdf) return symmetricCipher(spec, deriveKey(spec, key)); // pbkdf2 / scrypt / hkdf
  return symmetricCipher(spec, key);
}

function validateRules(file, rules = [], ciphers) {
  return rules.map((r, i) => {
    if (!LOCATIONS.includes(r.in)) fail(file, `apply rule #${i}: "in" must be one of ${LOCATIONS.join('/')}`);
    if (!(r.cipher in ciphers)) fail(file, `apply rule #${i}: unknown cipher "${r.cipher}"`);
    if ((r.in === 'header' || r.in === 'query' || r.in === 'form' || r.in === 'multipart' || r.in === 'cookie') && !r.name) fail(file, `apply rule #${i}: needs "name"`);
    // Optional pathRegex (0.3.0): the rule only applies to requests whose path matches -- lets one profile
    // hold a whole-body endpoint and a JSON-field endpoint on the same host without clobbering.
    let pathRe = null;
    if (r.pathRegex != null) {
      try { pathRe = new RegExp(r.pathRegex); } catch (e) { fail(file, `apply rule #${i}: bad pathRegex: ${e.message}`); }
    }
    // wrap: the field holds an encoded JSON document and the ciphertext sits inside it, e.g. base64({"d": <ct>})
    let wrap = null;
    if (r.wrap != null) {
      const w = r.wrap;
      if (!w.path) fail(file, `apply rule #${i}: wrap needs "path" (where the ciphertext sits inside the wrapped JSON)`);
      const encs = Array.isArray(w.encoding) ? w.encoding : [w.encoding || 'base64'];
      for (const e of encs) if (!ENCODINGS.includes(e)) fail(file, `apply rule #${i}: wrap encoding "${e}" unknown (${ENCODINGS.join(', ')})`);
      wrap = { encoding: Array.isArray(w.encoding) ? w.encoding : w.encoding || 'base64', path: w.path, parts: parsePath(w.path) };
    }
    return { ...r, parts: r.in === 'json' ? parsePath(r.path) : null, pathRe, wrap };
  });
}

// Integrity rules recompute a token/signature over the final message (see integrity.mjs).
// `target` is where the computed value is written; custom signers are preloaded here.
function validateIntegrity(file, rules = [], store, keySpecs) {
  return rules.map((r, i) => {
    if (!INTEGRITY_TYPES.has(r.type)) fail(file, `integrity #${i}: unknown type "${r.type}"`);
    // A timestamp/nonce used only inside another rule's input/format (e.g. "t={ts},v1={sig}") needs no field.
    const stateOnly = (r.type === 'timestamp' || r.type === 'nonce') && (!r.target || r.target.in === 'none');
    const t = stateOnly ? { in: 'none' } : r.target || {};
    if (!stateOnly && !LOCATIONS.includes(t.in)) fail(file, `integrity #${i}: target.in must be one of ${LOCATIONS.join('/')}`);
    // hmac/hash/sign "format" wraps the signature (timestamp's own "format" is ms/s/iso, unrelated).
    if (['hmac', 'hash', 'sign'].includes(r.type) && r.format != null && (typeof r.format !== 'string' || !r.format.includes('{sig}'))) {
      fail(file, `integrity #${i}: "format" must be a string containing {sig}`);
    }
    if ((t.in === 'header' || t.in === 'query' || t.in === 'form' || t.in === 'multipart') && !t.name) fail(file, `integrity #${i}: target needs "name"`);
    if (t.in === 'json' && !t.path) fail(file, `integrity #${i}: target needs "path"`);
    if ((r.type === 'hmac' || r.type === 'sign') && !(r.key in keySpecs)) fail(file, `integrity #${i}: unknown key "${r.key}"`);
    const out = { ...r, target: t.in === 'json' ? { ...t, parts: parsePath(t.path) } : { ...t } };
    if (r.type === 'custom') {
      if (!r.custom) fail(file, `integrity #${i}: custom needs "custom" module path`);
      out.__sign = loadCustomSign(path.resolve(path.dirname(file), r.custom), r, store);
    }
    return out;
  });
}

// Non-fatal config smells worth surfacing at load. Today: body-level rules that fight over the same
// body — an in:body cipher rewrites the WHOLE body, while in:json/form/multipart parse that body, so
// combining them in one direction silently clobbers one or the other (almost always a misconfig).
const BODY_PARSERS = new Set(['json', 'form', 'multipart']);
function collectWarnings(request, response, integrity, integrityResponse) {
  const out = [];
  const check = (dir, rules) => {
    // Rules pinned to different pathRegex values target different endpoints, so they never meet.
    const meet = (a, b) => !(a.pathRegex != null && b.pathRegex != null && a.pathRegex !== b.pathRegex);
    const bodies = rules.filter((r) => r.in === 'body');
    const parserRules = rules.filter((r) => BODY_PARSERS.has(r.in) && bodies.some((b) => meet(b, r)));
    const hasBody = parserRules.length > 0;
    const parsers = [...new Set(parserRules.map((r) => r.in))];
    if (hasBody && parsers.length) {
      out.push(`${dir}: an in:body rule and in:${parsers.join('/')} rule(s) both rewrite the body; they will clobber each other — keep one body strategy per direction`);
    }
  };
  check('apply.request', [...request, ...integrity.map((r) => ({ in: r.target.in }))]);
  check('apply.response', [...response, ...integrityResponse.map((r) => ({ in: r.target.in }))]);
  return out;
}

export function loadProfile(file, env = null) {
  let cfg;
  try {
    cfg = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    fail(file, `cannot read config: ${e.message}`);
  }
  if (cfg.schemaVersion !== SCHEMA_VERSION) {
    fail(file, `schemaVersion ${cfg.schemaVersion} not supported (server expects ${SCHEMA_VERSION})`);
  }
  if (!cfg.profile) fail(file, 'missing "profile"');

  const keySpecs = cfg.keys || {};
  const cipherSpecs = cfg.ciphers || {};
  const { store, captures } = resolveKeys(file, keySpecs);
  const scope = (cfg.scope || []).map((s) => ({
    host: String(s.host || '').toLowerCase(),
    port: s.port ?? null,
    pathRegex: s.pathRegex || '.*',
    pathRe: new RegExp(s.pathRegex || '.*'),
  }));

  const profile = {
    name: cfg.profile,
    file,
    scope,
    keyStore: store,
    keySpecs,
    captures,
    ciphers: {},
    request: [],
    response: [],
    selftestVectors: cfg.selftest || [],
  };

  // (Re)build every cipher from its spec against the current key store. Called once at
  // load and again each time a session key is captured, so pending ciphers come alive.
  const rebuild = () => {
    const ciphers = {};
    for (const [name, spec] of Object.entries(cipherSpecs)) {
      try {
        ciphers[name] = buildCipher(file, name, spec, store, keySpecs, cfg.selftest || [], env);
      } catch (e) {
        fail(file, `cipher "${name}": ${e.message}`);
      }
    }
    profile.ciphers = ciphers;
  };
  rebuild();

  profile.request = validateRules(file, cfg.apply?.request, profile.ciphers);
  profile.response = validateRules(file, cfg.apply?.response, profile.ciphers);
  profile.integrity = validateIntegrity(file, cfg.integrity, store, keySpecs);
  profile.integrityResponse = validateIntegrity(file, cfg.integrityResponse, store, keySpecs);
  profile.identified = Object.values(profile.ciphers).filter((c) => c.identified).map((c) => c.identified);
  profile.oracles = Object.entries(profile.ciphers).filter(([, c]) => c.oracle).map(([cipher, c]) => ({ cipher, fn: c.oracle.fn }));
  profile.warnings = collectWarnings(profile.request, profile.response, profile.integrity, profile.integrityResponse);

  // Runtime key capture: store the bytes and rebuild so dependent ciphers become usable.
  profile.setKey = (keyName, value, encoding) => {
    const spec = keySpecs[keyName];
    if (!spec || spec.source !== 'session') throw new Error(`"${keyName}" is not a session key`);
    store[keyName] = toBytes(value, encoding || spec.encoding || 'utf8');
    rebuild();
    return { keyName, pending: Object.values(profile.ciphers).some((c) => c.pending) };
  };

  return profile;
}

// Host patterns: exact, or a wildcard "*.example.com" / ".example.com" that also matches the apex.
function hostMatch(pattern, h) {
  if (!pattern) return false;
  if (pattern === h) return true;
  const base = pattern.startsWith('*.') ? pattern.slice(2) : pattern.startsWith('.') ? pattern.slice(1) : null;
  return base != null && (h === base || h.endsWith('.' + base));
}

export function inScope(profile, host, port, pathname) {
  const h = String(host || '').toLowerCase();
  return profile.scope.some((s) => hostMatch(s.host, h) && (s.port == null || s.port === port) && s.pathRe.test(pathname));
}

// ---- integrity vectors: {integrity: <rule index>, input: <signed text>, output: <digest as sent>} ----
// Other ways the same static key text may have been meant (a hex-looking string used as text, or the reverse).
function keyAlternatives(spec) {
  if (!spec || spec.source !== 'static' || typeof spec.value !== 'string') return [];
  const enc = spec.encoding || 'utf8';
  const v = spec.value;
  const alts = [];
  if (enc !== 'utf8') alts.push({ encoding: 'utf8', bytes: Buffer.from(v, 'utf8') });
  if (enc !== 'hex' && /^[0-9a-fA-F]+$/.test(v) && v.length % 2 === 0) alts.push({ encoding: 'hex', bytes: Buffer.from(v, 'hex') });
  if (enc !== 'base64' && /^[A-Za-z0-9+/]+={0,2}$/.test(v) && v.length % 4 === 0) alts.push({ encoding: 'base64', bytes: Buffer.from(v, 'base64') });
  return alts;
}
function integrityDigest(rule, key, input) {
  const alg = (rule.alg || 'sha256').toLowerCase();
  if (rule.type === 'hash') return crypto.createHash(alg).update(String(input), 'utf8').digest();
  return crypto.createHmac(alg, key).update(String(input), 'utf8').digest();
}
const sameBytes = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);

/**
 * Recompute a captured hmac/hash over its captured input. A mismatch is retried with the key text read another
 * way (utf8 / hex / base64); a match there, or in another output encoding, fixes the loaded rule for this
 * session and says so -- the config file is not changed.
 */
function integritySelftest(profile, v) {
  const label = `integrity#${v.integrity}`;
  const rule = profile.integrity[v.integrity];
  if (!rule) return { cipher: label, ok: false, error: 'no integrity rule at this index' };
  if (rule.type !== 'hmac' && rule.type !== 'hash') return { cipher: label, ok: true, note: `${rule.type}: not checked` };
  const seen = digestReadings(v.output);
  if (!seen.length) return { cipher: label, ok: false, error: 'captured output is not hex/base64' };
  const keys = rule.type === 'hash' ? [{ encoding: null, bytes: null }]
    : [{ encoding: (profile.keySpecs[rule.key] || {}).encoding || 'utf8', bytes: profile.keyStore[rule.key] }, ...keyAlternatives(profile.keySpecs[rule.key])];
  try {
    for (const [i, k] of keys.entries()) {
      if (rule.type === 'hmac' && !k.bytes) continue;
      const d = integrityDigest(rule, k.bytes, v.input);
      const hit = seen.find((r) => sameBytes(r.bytes, d));
      if (!hit) continue;
      const notes = [];
      if (i > 0) {
        profile.keyStore[rule.key] = k.bytes;
        notes.push(`key "${rule.key}" reproduces the capture only as ${k.encoding}: using that (fix the config)`);
      }
      const want = rule.outEncoding || 'hex';
      if (hit.encoding !== want && !(want === 'hex' && hit.encoding === 'hex-upper' && v.output === v.output.toLowerCase())) {
        rule.outEncoding = hit.encoding;
        notes.push(`outEncoding ${want} -> ${hit.encoding} (as captured)`);
      }
      return notes.length ? { cipher: label, ok: true, note: notes.join('; ') } : { cipher: label, ok: true };
    }
  } catch (e) {
    return { cipher: label, ok: false, error: e.message };
  }
  return { cipher: label, ok: false, error: `${rule.type} ${rule.alg || 'sha256'} over the captured input does not give the captured output (key or alg differs)` };
}

/** Check exported plaintext/ciphertext pairs against the config. Returns [{cipher, ok, error?, note?}]. */
export function selftest(profile) {
  return profile.selftestVectors.map((v) => {
    if (v.integrity != null) return integritySelftest(profile, v);
    const c = profile.ciphers[v.cipher];
    if (!c) return { cipher: v.cipher, ok: false, error: 'unknown cipher' };
    if (c.oracle) return { cipher: v.cipher, ok: true, note: 'oracle: computed by the page, checked when used' };
    if (c.unidentified) return { cipher: v.cipher, ok: false, error: 'not identified: ' + c.unidentified };
    if (c.pending) return { cipher: v.cipher, ok: false, error: 'session key not captured yet' };
    // A cipher whose IV sits in another field gets the vector's own iv for the decrypt check, and a scratch
    // field for the round-trip (encrypt writes a fresh IV there, decrypt reads it back).
    let scratch = v.iv;
    const given = { getIv: () => v.iv, setIv: () => {} };
    const roundTrip = { getIv: () => scratch, setIv: (x) => { scratch = x; } };
    try {
      if (c.decrypt(v.ciphertext, given) !== v.plain) return { cipher: v.cipher, ok: false, error: 'decrypt(ciphertext) != plain' };
      if (c.deterministic && c.encrypt(v.plain) !== v.ciphertext.trim()) {
        return { cipher: v.cipher, ok: false, error: 'encrypt(plain) != ciphertext' };
      }
      if (c.decrypt(c.encrypt(v.plain, roundTrip), roundTrip) !== v.plain) return { cipher: v.cipher, ok: false, error: 'round-trip failed' };
      return { cipher: v.cipher, ok: true };
    } catch (e) {
      return { cipher: v.cipher, ok: false, error: e.message };
    }
  });
}
