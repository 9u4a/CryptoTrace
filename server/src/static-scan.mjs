// Static scan of a JavaScript file for crypto calls, for targets the browser hook can't reach (an app's
// WebView, a bundle saved from Burp, a page with anti-debugging). No code runs: the source is read as text.
//   1. find call sites: CryptoJS-style AES/DES/TripleDES encrypt/decrypt, Hmac*, WebCrypto importKey,
//      Node createCipheriv/createDecipheriv (any receiver name, so minified bundles match too)
//   2. read the arguments: literals, X.enc.Utf8/Hex/Base64/Latin1.parse(...), mode/pad members, option
//      objects, and identifiers followed back to their last assignment before the call (a few hops)
//   3. optionally check each candidate against ciphertexts seen in traffic (samples): a candidate that turns
//      one into clean text is marked verified -- the strongest sign the key/IV/mode are right.
// Anything not resolved is listed in `unknown`, never guessed.
import { symmetricCipher, opensslPassphraseCipher, normalizePadding } from './cipher.mjs';
import { toBytes } from './encoding.mjs';

const MAX_SOURCE = 3 * 1024 * 1024;
const MAX_FINDINGS = 200;
const MAX_SAMPLES = 50;
const MAX_ARGS_LEN = 4000;
const HOPS = 4;

// ---- source handling: comments blanked (strings kept, they hold the keys) ----
function blankComments(src) {
  const out = src.split('');
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      i = skipString(src, i);
      continue;
    }
    // "\/" inside a regex literal (/https?:\/\//) is not a comment start
    if (c === '/' && src[i - 1] === '\\') { i++; continue; }
    if (c === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') out[i++] = ' ';
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end < 0 ? n : end + 2;
      for (; i < stop; i++) if (src[i] !== '\n') out[i] = ' ';
      continue;
    }
    i++;
  }
  return out.join('');
}

/** Index just past the string literal that starts at i. */
function skipString(src, i) {
  const q = src[i];
  i++;
  while (i < src.length) {
    const c = src[i];
    if (c === '\\') { i += 2; continue; }
    if (c === q) return i + 1;
    if (c === '\n' && q !== '`') return i; // unterminated: stop at the line end
    i++;
  }
  return i;
}

/** Split the text between "(" at open and its ")" into top-level arguments: { args:[{text, at}], end }. */
function splitArgs(src, open) {
  const args = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < src.length && i - open < MAX_ARGS_LEN; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') { i = skipString(src, i) - 1; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) {
        if (c !== ')') return null;
        const last = src.slice(start, i);
        if (last.trim() || args.length) args.push({ text: last.trim(), at: start });
        return { args, end: i + 1 };
      }
      depth--;
    } else if (c === ',' && depth === 0) {
      args.push({ text: src.slice(start, i).trim(), at: start });
      start = i + 1;
    }
  }
  return null;
}

/** The expression that starts at i and ends at a top-level , ; ) } or line end. */
function exprAt(src, i) {
  let depth = 0;
  const from = i;
  for (; i < src.length && i - from < MAX_ARGS_LEN; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') { i = skipString(src, i) - 1; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) break;
      depth--;
    } else if (depth === 0 && (c === ',' || c === ';' || c === '\n')) break;
  }
  return src.slice(from, i).trim();
}

const STRING_RE = /^(["'`])((?:\\.|(?!\1)[^\\])*)\1$/s;
function unquote(s) {
  const m = s.match(STRING_RE);
  if (!m || (m[1] === '`' && m[2].includes('${'))) return null;
  return m[2].replace(/\\(u\{?[0-9a-fA-F]+\}?|x[0-9a-fA-F]{2}|.)/gs, (_, e) => {
    if (e[0] === 'u') return String.fromCodePoint(parseInt(e.replace(/[u{}]/g, ''), 16));
    if (e[0] === 'x') return String.fromCharCode(parseInt(e.slice(1), 16));
    return { n: '\n', r: '\r', t: '\t', 0: '\0' }[e] ?? e;
  });
}

const ENC_PARSE = /^(?:[\w$]+\.)*enc\.(Utf8|Hex|Base64|Latin1|Base64url)\.parse\s*\(/;
const ENC_NAME = { Utf8: 'utf8', Hex: 'hex', Base64: 'base64', Latin1: 'latin1', Base64url: 'base64url' };
const IDENT_CHAIN = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;

/** Top-level "name: value" pairs of an object literal text ("{...}"). */
function objectProps(text) {
  const inner = text.trim().replace(/^\{/, '').replace(/\}$/, '');
  const props = {};
  let depth = 0, start = 0;
  const parts = [];
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === '"' || c === "'" || c === '`') { i = skipString(inner, i) - 1; continue; }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) { parts.push(inner.slice(start, i)); start = i + 1; }
  }
  parts.push(inner.slice(start));
  for (const p of parts) {
    const m = p.match(/^\s*["']?([A-Za-z_$][\w$]*)["']?\s*:\s*([\s\S]*)$/);
    if (m) props[m[1]] = m[2].trim();
    else if (/^\s*[A-Za-z_$][\w$]*\s*$/.test(p)) props[p.trim()] = p.trim(); // shorthand {iv}
  }
  return props;
}

/**
 * Resolve an expression found at position `pos` to what is known about it:
 *   { value, encoding, wordArray }  a byte value (a string literal is utf8 text)
 *   { member: "ECB" }               X.mode.ECB / X.pad.Pkcs7 (the last name)
 *   { props: {...} }                an object literal (values unresolved)
 *   null                            not resolvable statically
 */
function resolve(src, text, pos, hops = HOPS) {
  const t = String(text || '').trim();
  if (!t) return null;
  const lit = unquote(t);
  if (lit != null) return { value: lit, encoding: 'utf8', wordArray: false };
  // "a" + "b" (+ resolvable identifiers)
  if (/\+/.test(t) && !/^\{/.test(t)) {
    const parts = splitTop(t, '+');
    if (parts.length > 1) {
      const vals = parts.map((p) => resolve(src, p, pos, hops));
      if (vals.every((v) => v && v.value != null && v.encoding === 'utf8' && !v.wordArray)) {
        return { value: vals.map((v) => v.value).join(''), encoding: 'utf8', wordArray: false };
      }
    }
  }
  const enc = t.match(ENC_PARSE);
  if (enc && t.endsWith(')')) {
    const inner = resolve(src, t.slice(enc[0].length, -1), pos, hops);
    if (inner && inner.value != null) return { value: inner.value, encoding: ENC_NAME[enc[1]], wordArray: true };
    return null;
  }
  // Buffer.from(x, 'hex') / new TextEncoder().encode(x)
  const buf = t.match(/^Buffer\.from\s*\(([\s\S]*)\)$/);
  if (buf) {
    const a = splitTop(buf[1], ',');
    const inner = resolve(src, a[0], pos, hops);
    const e = a[1] ? unquote(a[1].trim()) : 'utf8';
    if (inner && inner.value != null && e) return { value: inner.value, encoding: e, wordArray: true };
    return null;
  }
  const te = t.match(/^new\s+TextEncoder\s*\(\s*\)\s*\.encode\s*\(([\s\S]*)\)$/);
  if (te) {
    const inner = resolve(src, te[1], pos, hops);
    return inner && inner.value != null ? { value: inner.value, encoding: 'utf8', wordArray: true } : null;
  }
  // enc.encode(x) where enc = new TextEncoder()
  const encCall = t.match(/^([A-Za-z_$][\w$]*)\.encode\s*\(([\s\S]*)\)$/);
  if (encCall && hops > 0) {
    const def = lastAssignment(src, encCall[1], pos);
    if (def && /^new\s+TextEncoder\s*\(\s*\)$/.test(def.text)) {
      const inner = resolve(src, encCall[2], pos, hops - 1);
      return inner && inner.value != null ? { value: inner.value, encoding: 'utf8', wordArray: true } : null;
    }
  }
  const member = t.match(/(?:^|\.)(?:mode|pad)\.([A-Za-z0-9_]+)$/);
  if (member) return { member: member[1] };
  if (t.startsWith('{') && t.endsWith('}')) return { props: objectProps(t) };
  if (IDENT_CHAIN.test(t) && hops > 0) {
    const name = t.split('.').pop();
    const def = lastAssignment(src, name, pos);
    if (def) return resolve(src, def.text, def.at, hops - 1);
  }
  return null;
}

function splitTop(t, sep) {
  const out = [];
  let depth = 0, start = 0;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === '"' || c === "'" || c === '`') { i = skipString(t, i) - 1; continue; }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === sep && depth === 0) { out.push(t.slice(start, i)); start = i + 1; }
  }
  out.push(t.slice(start));
  return out.map((s) => s.trim());
}

/** The last "name = expr" or "name: expr" before pos: { text, at }. */
function lastAssignment(src, name, pos) {
  const esc = name.replace(/\$/g, '\\$');
  const re = new RegExp(`(?:^|[^\\w$])${esc}\\s*(?:=(?![=>])|:(?!:))\\s*`, 'g');
  let best = null;
  const head = src.slice(0, pos);
  for (const m of head.matchAll(re)) {
    const at = m.index + m[0].length;
    // skip "a ? name : b" (a ternary, not a property) -- crude: the char before the name is "?"
    if (/\?\s*$/.test(head.slice(Math.max(0, m.index - 3), m.index + 1))) continue;
    best = at;
  }
  if (best == null) return null;
  const text = exprAt(src, best);
  return text ? { text, at: best } : null;
}

// ---- call patterns ----
const CALLS = [
  { kind: 'cipher', re: /\b(?:[\w$]+\.)?(AES|DES|TripleDES)\s*\.\s*(encrypt|decrypt)\s*\(/g },
  { kind: 'hmac', re: /\b(?:[\w$]+\.)?Hmac(SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|MD5)\s*\(/g },
  { kind: 'importKey', re: /\bsubtle\s*\.\s*importKey\s*\(/g },
  { kind: 'node', re: /\bcreate(Cipheriv|Decipheriv)\s*\(/g },
];

function lineOf(src, idx) {
  let line = 1;
  for (let i = src.indexOf('\n'); i >= 0 && i < idx; i = src.indexOf('\n', i + 1)) line++;
  return line;
}

const describe = (r) => (r && r.value != null ? { value: r.value, encoding: r.encoding } : null);

function cryptoJsFinding(src, m, args) {
  const [lib, op] = [m[1], m[2]];
  const f = { call: `${lib}.${op}`, op, unknown: [] };
  const key = resolve(src, args[1] && args[1].text, m.index);
  const opts = args[2] ? resolve(src, args[2].text, m.index) : null;
  const props = opts && opts.props ? opts.props : {};
  const modeR = props.mode ? resolve(src, props.mode, m.index) : null;
  const padR = props.padding ? resolve(src, props.padding, m.index) : null;
  const mode = (modeR && modeR.member ? modeR.member : props.mode ? null : 'CBC');
  const pad = (padR && padR.member ? padR.member : props.padding ? null : 'Pkcs7');
  if (!key) f.unknown.push('key');
  if (mode == null) f.unknown.push('mode');
  if (pad == null) f.unknown.push('padding');
  // CryptoJS: a string key is a passphrase (key and IV derived per message, "Salted__" output)
  if (key && !key.wordArray) {
    f.passphrase = true;
    f.key = { value: key.value, encoding: 'utf8' };
    f.cipher = { alg: lib === 'AES' ? 'aes-256-cbc' : lib === 'DES' ? 'des-cbc' : 'des-ede3-cbc', kdf: 'openssl-md5' };
    return f;
  }
  f.key = describe(key);
  const m2 = (mode || 'CBC').toLowerCase();
  const ivR = props.iv ? resolve(src, props.iv, m.index) : null;
  if (m2 !== 'ecb') {
    if (ivR && ivR.value != null) f.iv = describe(ivR);
    else f.unknown.push('iv');
  }
  const bytes = f.key ? safeLen(f.key) : 0;
  const alg = lib === 'AES' ? (bytes === 16 || bytes === 24 || bytes === 32 ? `aes-${bytes * 8}-${m2}` : `aes-?-${m2}`)
    : lib === 'DES' ? `des-${m2}` : `des-ede3-${m2}`;
  f.cipher = { alg, padding: pad ? normalizePadding(pad) || pad : 'pkcs7' };
  if (f.iv) f.cipher.iv = f.iv;
  else if (m2 === 'ecb') f.cipher.iv = null;
  return f;
}

function safeLen(k) {
  try { return toBytes(k.value, k.encoding).length; } catch (_) { return 0; }
}

function findingAt(src, kind, m) {
  const open = src.indexOf('(', m.index + m[0].length - 1);
  const parsed = splitArgs(src, open);
  if (!parsed) return null;
  const args = parsed.args;
  const snippet = src.slice(m.index, Math.min(parsed.end, m.index + 200)).replace(/\s+/g, ' ');
  let f;
  if (kind === 'cipher') f = cryptoJsFinding(src, m, args);
  else if (kind === 'hmac') {
    const key = resolve(src, args[1] && args[1].text, m.index);
    f = { call: `Hmac${m[1]}`, op: 'hmac', digest: m[1].toLowerCase(), key: key && key.value != null ? { value: key.value, encoding: key.wordArray ? key.encoding : 'utf8' } : null, unknown: key ? [] : ['key'] };
  } else if (kind === 'importKey') {
    const fmt = args[0] ? unquote(args[0].text) : null;
    const key = fmt === 'raw' ? resolve(src, args[1] && args[1].text, m.index) : null;
    const algR = args[2] ? resolve(src, args[2].text, m.index) : null;
    let name = algR && algR.value != null ? algR.value : null;
    let hash = null;
    if (algR && algR.props) {
      name = algR.props.name ? unquote(algR.props.name) || (resolve(src, algR.props.name, m.index) || {}).value || null : null;
      if (algR.props.hash) {
        const h = algR.props.hash.trim();
        hash = unquote(h) || (h.startsWith('{') ? unquote(objectProps(h).name || '') : null);
      }
    }
    f = { call: 'subtle.importKey', op: 'importKey', webcrypto: name, unknown: [] };
    if (hash) f.digest = hash.replace('-', '').toLowerCase();
    if (fmt !== 'raw') f.unknown.push(`key format ${fmt || '?'}`);
    if (key && key.value != null) f.key = { value: key.value, encoding: key.encoding }; else f.unknown.push('key');
    if (!name) f.unknown.push('algorithm');
    const wc = String(name || '').toUpperCase().match(/^AES-(GCM|CBC|CTR)$/);
    if (wc && f.key) {
      const n = safeLen(f.key);
      // the IV is given to encrypt()/decrypt(), not here: a common layout (IV first) is tried when verifying
      f.cipher = { alg: `aes-${n * 8}-${wc[1].toLowerCase()}`, padding: 'pkcs7', iv: { from: 'prefix', length: wc[1] === 'GCM' ? 12 : 16 } };
      f.unknown.push('iv (passed to encrypt/decrypt; tried as a prefix)');
    }
  } else {
    const alg = args[0] ? resolve(src, args[0].text, m.index) : null;
    const key = resolve(src, args[1] && args[1].text, m.index);
    const iv = args[2] ? resolve(src, args[2].text, m.index) : null;
    f = { call: `create${m[1]}`, op: m[1] === 'Cipheriv' ? 'encrypt' : 'decrypt', unknown: [] };
    if (alg && alg.value != null) f.cipher = { alg: alg.value.toLowerCase(), padding: 'pkcs7' }; else f.unknown.push('algorithm');
    if (key && key.value != null) f.key = describe(key); else f.unknown.push('key');
    if (iv && iv.value != null) f.iv = describe(iv);
    else if (!/-ecb$/.test((f.cipher || {}).alg || '')) f.unknown.push('iv');
    if (f.cipher && f.iv) f.cipher.iv = f.iv;
  }
  return { ...f, line: lineOf(src, m.index), snippet };
}

// ---- verification against ciphertexts seen in traffic ----
function plausible(text) {
  if (typeof text !== 'string' || !text.length || text.includes('�')) return false;
  let printable = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) printable++;
  }
  return printable / [...text].length >= 0.95;
}

function sampleEncodings(s) {
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) return ['hex', 'base64'];
  if (/^[A-Za-z0-9_-]+$/.test(s) && /[-_]/.test(s)) return ['base64url'];
  return ['base64'];
}

function verify(f, samples) {
  if (!f.cipher || !f.key || !samples.length || /\?/.test(f.cipher.alg)) return null;
  const ivOptions = f.cipher.kdf ? [undefined]
    : f.cipher.iv ? [f.cipher.iv]
    : /-ecb$/.test(f.cipher.alg) ? [undefined]
    : [{ from: 'prefix', length: /-gcm$/.test(f.cipher.alg) ? 12 : 16 }];
  let key;
  try { key = toBytes(f.key.value, f.key.encoding); } catch (_) { return null; }
  for (const [i, s] of samples.entries()) {
    for (const outEncoding of sampleEncodings(s)) {
      for (const iv of ivOptions) {
        const spec = { ...f.cipher, outEncoding };
        if (iv === undefined) delete spec.iv; else spec.iv = iv;
        try {
          const c = f.cipher.kdf ? opensslPassphraseCipher(spec, key) : symmetricCipher(spec, key);
          const plain = c.decrypt(s);
          if (plausible(plain)) {
            return { sample: i, preview: plain.slice(0, 120), cipher: { ...spec } };
          }
        } catch (_) { /* wrong guess */ }
      }
    }
  }
  return null;
}

/**
 * args: { source, url?, samples?: [ciphertext strings seen in traffic] }
 * -> { findings: [{ line, call, op, cipher?, key?, iv?, passphrase?, digest?, unknown, snippet, verified? }],
 *      truncated? }
 */
export function staticScan({ source, url = '', samples = [] } = {}) {
  const raw = String(source || '');
  if (raw.length > MAX_SOURCE) throw new Error('script is larger than 3 MiB');
  const src = blankComments(raw);
  const findings = [];
  const seen = new Set();
  for (const { kind, re } of CALLS) {
    re.lastIndex = 0;
    for (const m of src.matchAll(re)) {
      if (findings.length >= MAX_FINDINGS) break;
      if (seen.has(m.index)) continue;
      seen.add(m.index);
      let f;
      try { f = findingAt(src, kind, m); } catch (_) { f = null; }
      if (f) findings.push(f);
    }
  }
  findings.sort((a, b) => a.line - b.line);
  const pool = (Array.isArray(samples) ? samples : []).map(String).filter((s) => s.length >= 16 && s.length <= 65536).slice(0, MAX_SAMPLES);
  for (const f of findings) {
    const v = verify(f, pool);
    if (v) {
      f.verified = v;
      f.cipher = v.cipher;
    }
  }
  return { url, findings, ...(findings.length >= MAX_FINDINGS ? { truncated: true } : {}) };
}
