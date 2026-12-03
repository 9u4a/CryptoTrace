// Apply a profile's rules to an HTTP message.
// Message shape (what Burp sends): { headers: [[name, value], ...], body: string, path?: string }
// `path` (with query string) is only present for requests.
import { getAt, setAt, parsePath, expand } from './jsonpath.mjs';
import { computeRule } from './integrity.mjs';
import { toBytes, fromBytes } from './encoding.mjs';

export const PLAIN_MARKER = 'x-ct-plain';
// A field whose cipher can only encrypt (e.g. RSA with just the public key) can't be shown as plaintext.
// Decrypt shows it as KEEP + <ciphertext>; encrypt sends such a value back unchanged (instead of encrypting
// the ciphertext again). Replace the whole value with plaintext to have that encrypted.
export const KEEP = 'ct-keep:';

// A thrown non-Error (custom module `throw "x"`) has no .message; never let an error text go missing.
export const errorText = (e) => (e && typeof e.message === 'string' && e.message) || String(e) || 'error';

const findHeader = (headers, name) => headers.findIndex(([n]) => n.toLowerCase() === name.toLowerCase());

function splitPath(p = '') {
  const i = p.indexOf('?');
  return i < 0 ? [p, ''] : [p.slice(0, i), p.slice(i + 1)];
}

function queryGet(qs, name) {
  for (const pair of qs.split('&')) {
    const eq = pair.indexOf('=');
    if (eq > 0 && decodeURIComponent(pair.slice(0, eq)) === name) return decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, ' '));
  }
  return undefined;
}

// A ciphertext field read raw: '+' stays '+'. Pages that build the query by string concatenation send base64
// with a literal '+', which form decoding would turn into a space (and the base64 decoder would then drop).
function queryGetLiteralPlus(qs, name) {
  for (const pair of qs.split('&')) {
    const eq = pair.indexOf('=');
    if (eq > 0 && decodeURIComponent(pair.slice(0, eq)) === name) {
      const raw = pair.slice(eq + 1);
      try { return decodeURIComponent(raw); } catch { return raw; }
    }
  }
  return undefined;
}

function querySet(qs, name, value) {
  return qs
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      return eq > 0 && decodeURIComponent(pair.slice(0, eq)) === name ? `${pair.slice(0, eq)}=${encodeURIComponent(value)}` : pair;
    })
    .join('&');
}

// Update the field if present, else append it (used when an integrity target field is new).
function querySetOrAdd(qs, name, value) {
  if (queryGet(qs, name) !== undefined) return querySet(qs, name, value);
  const pair = `${encodeURIComponent(name)}=${encodeURIComponent(value)}`;
  return qs ? `${qs}&${pair}` : pair;
}

// ---- Cookie header: one named cookie's value, the other cookies untouched ----
function cookieGet(header, name) {
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}
function cookieSet(header, name, value) {
  return String(header).split(';').map((part) => {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return `${part.slice(0, i + 1)}${value}`;
    return part;
  }).join(';');
}
const uriDecode = (v) => { try { return decodeURIComponent(v); } catch { return v; } };

// ---- multipart/form-data: operate on one named text field's value, structure preserved ----
// Only text fields (UTF-8 bodies); binary file parts travel base64 (bodyEncoding) and are out of scope.
function boundaryOf(headers) {
  const i = findHeader(headers, 'content-type');
  if (i < 0) return null;
  const m = /boundary=("?)([^";]+)\1/i.exec(headers[i][1]);
  return m ? m[2] : null;
}
function partValue(part) {
  const h = part.indexOf('\r\n\r\n');
  if (h < 0) return null;
  const nm = /name="([^"]*)"/i.exec(part.slice(0, h));
  if (!nm) return null;
  let val = part.slice(h + 4);
  if (val.endsWith('\r\n')) val = val.slice(0, -2);
  return { name: nm[1], headEnd: h + 4, value: val };
}
function multipartGet(body, boundary, name) {
  for (const part of body.split('--' + boundary)) {
    const p = partValue(part);
    if (p && p.name === name) return p.value;
  }
  return undefined;
}
function multipartSet(body, boundary, name, value) {
  const delim = '--' + boundary;
  const parts = body.split(delim);
  for (let k = 0; k < parts.length; k++) {
    const p = partValue(parts[k]);
    if (p && p.name === name) {
      const trail = parts[k].endsWith('\r\n') ? '\r\n' : '';
      parts[k] = parts[k].slice(0, p.headEnd) + value + trail;
      return parts.join(delim);
    }
  }
  return body;
}

// Plaintext that is itself JSON is shown as a nested object so it can be edited in place,
// and serialized back (compact) before encryption.
const embed = (plain) => {
  try {
    const v = JSON.parse(plain);
    return v !== null && typeof v === 'object' ? v : plain;
  } catch {
    return plain;
  }
};
const unembed = (v) => (typeof v === 'string' ? v : JSON.stringify(v));

// Whole-body plaintext that is JSON is shown pretty-printed. Only when compact <-> pretty round-trips exactly
// (no 1.0 / big-int / escape drift), so re-encrypting an unedited body yields the original plaintext.
const pretty = (plain) => {
  try {
    const v = JSON.parse(plain);
    if (v === null || typeof v !== 'object' || JSON.stringify(v) !== plain) return plain;
    return JSON.stringify(v, null, 2);
  } catch {
    return plain;
  }
};
// Inverse of pretty(): compact only text that is exactly our pretty form; anything else is encrypted verbatim.
const compact = (text) => {
  try {
    const v = JSON.parse(text);
    return v !== null && typeof v === 'object' && JSON.stringify(v, null, 2) === text ? JSON.stringify(v) : text;
  } catch {
    return text;
  }
};

/**
 * direction: 'decrypt' | 'encrypt'. Returns { message, applied: [{in, where, ok, error?}] }.
 * Never throws for a single location; failures are reported per rule and the value is left as-is.
 */
export function transform(profile, rules, msg, direction, integrity = [], requestPath = null) {
  const headers = msg.headers.map(([n, v]) => [n, v]);
  let body = msg.body ?? '';
  let [pathname, qs] = splitPath(msg.path);
  // Path a rule's pathRegex is tested against: the request's own path, or the one passed for a response.
  const rulePath = requestPath != null ? splitPath(requestPath)[0] : pathname;
  const applied = [];
  let json; // parsed lazily, shared by all json rules
  // A field elsewhere in this message (where a cipher keeps its IV): read and written in place.
  const field = (loc) => ({
    get() {
      if (loc.in === 'header') { const i = findHeader(headers, loc.name); return i < 0 ? undefined : headers[i][1]; }
      if (loc.in === 'query') return queryGet(qs, loc.name);
      if (loc.in === 'form') return queryGet(body, loc.name);
      if (loc.in === 'json') { json ??= JSON.parse(body); return getAt(json, parsePath(loc.path)); }
      throw new Error(`iv field: unsupported location "${loc.in}"`);
    },
    set(v) {
      if (loc.in === 'header') { const i = findHeader(headers, loc.name); if (i < 0) headers.push([loc.name, v]); else headers[i][1] = v; }
      else if (loc.in === 'query') qs = querySetOrAdd(qs, loc.name, v);
      else if (loc.in === 'form') body = querySetOrAdd(body, loc.name, v);
      else if (loc.in === 'json') { json ??= JSON.parse(body); setAt(json, parsePath(loc.path), v); }
      else throw new Error(`iv field: unsupported location "${loc.in}"`);
    },
  });
  const ctxOf = (cipher) => {
    if (!cipher.ivField) return undefined;
    const f = field(cipher.ivField);
    return { getIv: f.get, setIv: f.set };
  };
  const dec = (cipher, v) => (cipher.canDecrypt === false ? KEEP + v : cipher.decrypt(v, ctxOf(cipher)));
  const enc = (cipher, v) => (typeof v === 'string' && v.startsWith(KEEP) ? v.slice(KEEP.length) : cipher.encrypt(v, ctxOf(cipher)));
  const plainRun = (cipher, v) => (direction === 'decrypt' ? dec(cipher, v) : enc(cipher, v));

  // A wrapped field (rule.wrap): the value is encoding(JSON text) with the ciphertext at wrap.path inside.
  // Decrypt shows the inner JSON with that ciphertext replaced by its plaintext; encrypt does the reverse and
  // re-encodes. Returned as an object for a JSON field (edited in place), as compact JSON text elsewhere.
  const wrapDec = (w, cipher, v) => {
    const inner = JSON.parse(toBytes(String(v), w.encoding).toString('utf8'));
    let any = false;
    for (const parts of expand(inner, w.parts)) {
      const x = getAt(inner, parts);
      if (x === undefined) continue;
      setAt(inner, parts, cipher.canDecrypt === false ? KEEP + x : embed(dec(cipher, String(x))));
      any = true;
    }
    if (!any) throw new Error(`wrapped JSON has nothing at ${w.path}`);
    return inner;
  };
  const wrapEnc = (w, cipher, v) => {
    const inner = typeof v === 'string' ? JSON.parse(v) : v;
    for (const parts of expand(inner, w.parts)) {
      const x = getAt(inner, parts);
      if (x !== undefined) setAt(inner, parts, enc(cipher, unembed(x)));
    }
    return fromBytes(Buffer.from(JSON.stringify(inner), 'utf8'), w.encoding);
  };
  let run = plainRun;

  for (const r of rules) {
    if (r.pathRe && !r.pathRe.test(rulePath || '')) continue;
    const cipher = profile.ciphers[r.cipher];
    run = r.wrap
      ? (c, v) => (direction === 'decrypt' ? JSON.stringify(wrapDec(r.wrap, c, v)) : wrapEnc(r.wrap, c, v))
      : plainRun;
    const where = r.in === 'json' ? r.path : r.name || 'body';
    try {
      if (r.in === 'body' && r.wrap) {
        if (!body) continue;
        body = direction === 'decrypt' ? JSON.stringify(wrapDec(r.wrap, cipher, body), null, 2) : wrapEnc(r.wrap, cipher, body);
      } else if (r.in === 'body') {
        if (!body) continue;
        body = direction === 'decrypt' ? (cipher.canDecrypt === false ? KEEP + body : pretty(dec(cipher, body)))
          : body.startsWith(KEEP) ? body.slice(KEEP.length) : enc(cipher, compact(body));
      } else if (r.in === 'header') {
        const i = findHeader(headers, r.name);
        if (i < 0) continue;
        headers[i][1] = run(cipher, headers[i][1]);
      } else if (r.in === 'query') {
        const v = direction === 'decrypt' ? queryGetLiteralPlus(qs, r.name) : queryGet(qs, r.name);
        if (v === undefined) continue;
        qs = querySet(qs, r.name, run(cipher, v));
      } else if (r.in === 'form') {
        // x-www-form-urlencoded body: same shape as a query string
        const v = direction === 'decrypt' ? queryGetLiteralPlus(body, r.name) : queryGet(body, r.name);
        if (v === undefined) continue;
        body = querySet(body, r.name, run(cipher, v));
      } else if (r.in === 'cookie') {
        // A page that set it with encodeURIComponent (rule.urlEncoded, learned at capture) gets it back encoded.
        // Shown plaintext is encoded only where it would break the header (; , whitespace).
        const i = findHeader(headers, 'cookie');
        if (i < 0) continue;
        const raw = cookieGet(headers[i][1], r.name);
        if (raw === undefined) continue;
        const v = r.urlEncoded || /%[0-9A-Fa-f]{2}/.test(raw) ? uriDecode(raw) : raw;
        let out = run(cipher, v);
        if (direction === 'decrypt') { if (/[;,\s]/.test(out)) out = encodeURIComponent(out); }
        else if (r.urlEncoded) out = encodeURIComponent(out);
        headers[i][1] = cookieSet(headers[i][1], r.name, out);
      } else if (r.in === 'multipart') {
        const boundary = boundaryOf(headers);
        if (!boundary) continue;
        const v = multipartGet(body, boundary, r.name);
        if (v === undefined) continue;
        body = multipartSet(body, boundary, r.name, run(cipher, v));
      } else if (r.in === 'json') {
        json ??= JSON.parse(body);
        const paths = expand(json, r.parts); // [*]/..key fan out; a plain path stays single
        let any = false;
        for (const parts of paths) {
          const v = getAt(json, parts);
          if (v === undefined) continue;
          if (r.wrap) setAt(json, parts, direction === 'decrypt' ? wrapDec(r.wrap, cipher, v) : wrapEnc(r.wrap, cipher, v));
          else setAt(json, parts, direction === 'decrypt' ? (cipher.canDecrypt === false ? KEEP + v : embed(dec(cipher, v)))
            : enc(cipher, unembed(v)));
          any = true;
        }
        if (!any) continue;
      }
      applied.push({ in: r.in, where, ok: true });
    } catch (e) {
      applied.push({ in: r.in, where, ok: false, error: errorText(e) });
    }
  }
  if (json !== undefined) body = direction === 'decrypt' ? JSON.stringify(json, null, 2) : JSON.stringify(json);

  // Integrity: recompute tokens/signatures over the FINAL (re-encrypted) message, encrypt-only.
  // Rules run in config order so a timestamp/nonce can feed a later hmac's {ts}/{nonce}.
  if (direction === 'encrypt' && integrity.length) {
    const state = {};
    const read = (kind, key) => {
      if (kind === 'body') return body;
      if (kind === 'header') { const i = findHeader(headers, key); return i < 0 ? '' : headers[i][1]; }
      if (kind === 'query') { const v = queryGet(qs, key); return v === undefined ? '' : v; }
      if (kind === 'form') { const v = queryGet(body, key); return v === undefined ? '' : v; }
      if (kind === 'multipart') { const bd = boundaryOf(headers); const v = bd ? multipartGet(body, bd, key) : undefined; return v === undefined ? '' : v; }
      if (kind === 'json') { try { return String(getAt(JSON.parse(body), parsePath(key)) ?? ''); } catch { return ''; } }
      return '';
    };
    const loadCustom = (rule) => rule.__sign;
    for (const r of integrity) {
      const t = r.target;
      const where = t.in === 'json' ? t.path : t.name || 'body';
      try {
        const value = computeRule(r, { read, keyStore: profile.keyStore || {}, state, loadCustom });
        if (t.in === 'none') { applied.push({ in: 'none', where: r.type, integrity: r.type, ok: true }); continue; }
        if (t.in === 'header') { const i = findHeader(headers, t.name); if (i < 0) headers.push([t.name, value]); else headers[i][1] = value; }
        else if (t.in === 'query') qs = querySetOrAdd(qs, t.name, value);
        else if (t.in === 'form') body = querySetOrAdd(body, t.name, value);
        else if (t.in === 'multipart') { const bd = boundaryOf(headers); if (bd) body = multipartSet(body, bd, t.name, value); }
        else if (t.in === 'body') body = value;
        else if (t.in === 'json') { const j = JSON.parse(body); setAt(j, t.parts, value); body = JSON.stringify(j); }
        applied.push({ in: t.in, where, integrity: r.type, ok: true });
      } catch (e) {
        applied.push({ in: t.in, where, integrity: r.type, ok: false, error: errorText(e) });
      }
    }
  }

  const out = { headers, body };
  if (msg.path !== undefined) out.path = qs ? `${pathname}?${qs}` : pathname;
  // Binary bodies travel to/from Burp as base64 (bodyEncoding). On encrypt the produced body is the
  // re-encrypted bytes (the in:body cipher's outEncoding should match), so Burp base64-decodes it back
  // to the wire. On decrypt the body is plaintext text for the editor, so the flag is dropped.
  if (direction === 'encrypt' && msg.bodyEncoding) out.bodyEncoding = msg.bodyEncoding;
  return { message: out, applied };
}
