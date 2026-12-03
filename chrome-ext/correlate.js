'use strict';

/* Correlate captured crypto calls with where their ciphertext travels (fetch/XHR transport records), to
 * learn each cipher's apply location. Pure (no DOM): exposed as window.correlate(transportRecord, records),
 * which sets `apply` / `applyResponse` on the matching cipher records. Used by panel.js. */
(function () {
  // Match a ciphertext even when the field re-encodes it: URL-encoded, or base64 padding stripped.
  // JSON field values arrive already unescaped. Ciphertexts shorter than MIN_CT are too ambiguous to
  // correlate by substring (they would spuriously match unrelated fields), so they are ignored.
  const MIN_CT = 8;
  const _urldec = (s) => { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch (_) { return String(s); } };
  function cipherMatch(value, target) {
    if (!value || !target || target.length < MIN_CT) return false;
    const hay = [String(value), _urldec(value)];
    const needles = [target, target.replace(/=+$/, '')];
    return hay.some((h) => needles.some((n) => n && n.length >= MIN_CT && h.includes(n)));
  }

  // ---- byte-level matching ------------------------------------------------
  // Many pages re-encode the cipher's bytes before sending (base64 -> hex, base64url) or glue the IV in
  // front, which plain substring matching can't see (a 16-byte prefix shifts base64 alignment). So a value
  // that didn't match as text is decoded as hex/base64/base64url and compared as bytes.
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; // leakcheck:allow
  function b64Decode(s) {
    const out = [];
    let acc = 0, bits = 0;
    for (const ch of s.replace(/=+$/, '')) {
      const v = B64.indexOf(ch);
      if (v < 0) return null;
      acc = ((acc << 6) | v) & 0xffffff; bits += 6;
      if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
    }
    return out;
  }
  // Byte readings of a text value: [{encoding, bytes}].
  function readings(text) {
    const s = String(text || '').trim();
    const out = [];
    if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
      const b = [];
      for (let i = 0; i < s.length; i += 2) b.push(parseInt(s.slice(i, i + 2), 16));
      out.push({ encoding: 'hex', bytes: b });
    }
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(s)) { const b = b64Decode(s); if (b) out.push({ encoding: 'base64', bytes: b }); }
    if (/^[A-Za-z0-9_-]+={0,2}$/.test(s) && /[-_]/.test(s)) {
      const b = b64Decode(s.replace(/-/g, '+').replace(/_/g, '/'));
      if (b) out.push({ encoding: 'base64url', bytes: b });
    }
    return out;
  }
  // Bytes of a recorded value (what the hook captured), if it is binary-encoded.
  function recordedBytes(v) {
    if (!v || v.value == null) return null;
    const r = readings(v.value).find((x) => x.encoding === v.encoding);
    return r ? r.bytes : null;
  }
  const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const endsWith = (a, b) => a.length >= b.length && b.every((x, i) => x === a[a.length - b.length + i]);

  // Where a recorded ciphertext sits in one transport value: text match, else byte match (re-encoded,
  // or IV-prefixed). Returns extra placement fields, or null.
  function placeIn(value, rec, key) {
    const target = rec[key] && rec[key].value;
    // A text hit inside a LONGER value can still be an IV glued in front (a 12-byte IV keeps base64 aligned),
    // so look at the bytes too; an exact text hit needs nothing more.
    if (cipherMatch(value, target)) {
      const v = String(value);
      if (v === target || _urldec(v) === target || v.replace(/=+$/, '') === String(target).replace(/=+$/, '')) return {};
      const bm = byteMatch(value, rec, key);
      if (bm) return bm;
      return isDigest(rec) ? { token: String(target), sent: capSent(v) } : {};
    }
    const bm = byteMatch(value, rec, key);
    // a whole-value digest written differently (upper-case hex, base64): keep the exact text for its case
    if (bm && isDigest(rec) && !bm.ivPrefix) return { ...bm, token: String(value).trim() };
    return bm || (isDigest(rec) ? tokenMatch(value, rec, key) : null);
  }
  // A hash/HMAC/signature output is often one part of a larger value: "sha256=<hex>", "t=..,v1=<hex>",
  // "Signature keyId=..,signature=<b64>". Keep the whole sent value so the config can rebuild it around
  // the new signature, and the exact token so its encoding/case is known.
  const isDigest = (rec) => rec && (rec.op === 'hmac' || rec.op === 'hash' || rec.op === 'digest' || rec.op === 'sign');
  const capSent = (v) => (v.length <= 1024 ? v : null);
  function tokenMatch(value, rec, key) {
    const v = String(value || '');
    if (v.length > 1024) return null;
    const ct = recordedBytes(rec[key]);
    if (!ct || ct.length < MIN_CT) return null;
    for (const tok of v.split(/[\s,;:=".]+/)) {
      if (tok.length < MIN_CT || tok === v) continue;
      // the '=' separator cuts base64 padding off: try the token with its padding first
      const padded = v.slice(v.indexOf(tok)).match(/^[A-Za-z0-9+/_-]+={1,2}/);
      for (const t of padded ? [padded[0], tok] : [tok]) {
        for (const { encoding, bytes } of readings(t)) {
          if (sameBytes(bytes, ct)) return { ...(encoding === rec[key].encoding ? {} : { encoding }), token: t, sent: v };
        }
      }
    }
    return null;
  }
  function byteMatch(value, rec, key) {
    const ct = recordedBytes(rec[key]);
    if (!ct || ct.length < MIN_CT) return null;
    for (const { encoding, bytes } of readings(value)) {
      const extra = encoding === rec[key].encoding ? {} : { encoding };
      if (sameBytes(bytes, ct)) return extra;
      if (bytes.length > ct.length && endsWith(bytes, ct)) {
        const prefix = bytes.slice(0, bytes.length - ct.length);
        const iv = recordedBytes(rec.iv);
        if (!iv || sameBytes(prefix, iv)) return { ...extra, ivPrefix: prefix.length };
      }
    }
    return null;
  }

  // ---- wrapped values: hex / base64 (up to 4 layers) of a JSON document with the ciphertext inside ----
  // e.g. {"wrapped": base64('{"d":"<ct>","ts":1}')}. Each layer must decode to readable UTF-8 text.
  const MAX_PEEL = 4;
  const MAX_WRAPPED = 65536;
  function utf8Text(bytes) {
    if (bytes.length > MAX_WRAPPED) return null;
    let bin = '';
    for (let i = 0; i < bytes.length; i += 4096) bin += String.fromCharCode.apply(null, bytes.slice(i, i + 4096));
    let s;
    try { s = decodeURIComponent(escape(bin)); } catch (_) { return null; }
    return /^[\t\n\r\x20-\x7e\u00a0-\uffff]*$/.test(s) ? s : null;
  }
  function peelJson(value) {
    let s = String(value || '').trim();
    if (s.length < 16 || s.length > MAX_WRAPPED * 2) return null;
    const layers = []; // outermost first
    for (let i = 0; i < MAX_PEEL; i++) {
      let text = null, layer = null;
      for (const r of readings(s)) { text = utf8Text(r.bytes); if (text != null) { layer = r.encoding; break; } }
      if (text == null) return null;
      layers.push(layer);
      const t = text.trim();
      if (t[0] === '{' || t[0] === '[') {
        try { const j = JSON.parse(t); if (j && typeof j === 'object') return { layers, json: j }; } catch (_) { /* not JSON: peel on */ }
      }
      if (t === s || t.length < 16) return null;
      s = t;
    }
    return null;
  }
  // String values inside a JSON document, with the same "$.a.b" / "$.a[0]" paths the transport hook uses.
  function jsonStrings(j) {
    const out = [];
    const walk = (v, p, depth) => {
      if (depth > 8 || out.length > 200) return;
      if (typeof v === 'string') out.push({ path: p, value: v });
      else if (v && typeof v === 'object') for (const k of Object.keys(v)) walk(v[k], Array.isArray(v) ? `${p}[${k}]` : `${p}.${k}`, depth + 1);
    };
    walk(j, '$', 0);
    return out;
  }
  // The longest candidate placed in one of the wrapped document's fields: {rec, extra, wrap} or null.
  function placeWrapped(value, candidates, key) {
    const peeled = peelJson(value);
    if (!peeled) return null;
    let found = null;
    for (const f of jsonStrings(peeled.json)) {
      for (const r of candidates) {
        const extra = placeIn(f.value, r, key);
        if (extra && (!found || r[key].value.length >= found.rec[key].value.length)) {
          // the server's layer list is innermost first: ["base64","hex"] = hex(base64(json))
          const encoding = peeled.layers.length === 1 ? peeled.layers[0] : peeled.layers.slice().reverse();
          found = { rec: r, extra, wrap: { encoding, path: f.path } };
        }
      }
    }
    return found;
  }

  // The values a transport record carries, each with its location.
  function slotsOf(t) {
    const out = [];
    const b = t.body || {};
    if (b.kind === 'json' && Array.isArray(b.fields)) for (const f of b.fields) out.push({ loc: { in: 'json', path: f.path }, value: f.value });
    else if ((b.kind === 'form' || b.kind === 'multipart') && Array.isArray(b.fields)) for (const f of b.fields) out.push({ loc: { in: b.kind, name: f.name }, value: f.value });
    else if (b.kind === 'text' && b.sample) out.push({ loc: { in: 'body' }, value: b.sample });
    for (const [name, value] of t.headers || []) out.push({ loc: { in: 'header', name }, value });
    for (const [name, value] of t.query || []) out.push({ loc: { in: 'query', name }, value });
    // cookies: matched on their URL-decoded value; a URL-encoded one is re-encoded by the server (urlEncoded)
    for (const [name, value] of t.cookies || []) out.push({ loc: { in: 'cookie', name }, value, cookieEncoded: /%[0-9A-Fa-f]{2}/.test(value) });
    return out;
  }

  // An IV the page sends in its own field (e.g. {iv, ct} JSON or an X-IV header), for the server's
  // iv {from:"field"}. Only locations the server can read an IV from.
  const IV_LOCS = new Set(['json', 'header', 'query', 'form']);
  function ivFieldOf(rec, slots, used) {
    const iv = recordedBytes(rec.iv);
    if (!iv || iv.length < 8) return null;
    for (const s of slots) {
      if (s === used || !IV_LOCS.has(s.loc.in)) continue;
      const hit = readings(s.value).find((r) => sameBytes(r.bytes, iv));
      if (hit) return { ...s.loc, encoding: hit.encoding };
    }
    return null;
  }

  // A request transport record: find where recent cipher OUTPUTS (ciphertext) are placed -> apply.
  // A response transport record: find where recent DECRYPT INPUTS (ciphertext) sit -> applyResponse.
  // `at` = the request path, used to pin rules per endpoint.
  function pathOf(url) {
    try { return new URL(url, 'http://x').pathname; } catch (_) { return ''; }
  }

  function place(t, candidates, key, prop, extra) {
    const at = pathOf(t.url);
    const slots = slotsOf(t);
    for (const slot of slots) {
      // the LONGEST matching ciphertext wins: the most specific placement, so a short output can't shadow the real one
      let best = null, bestExtra = null;
      for (const r of candidates) {
        const extra = placeIn(slot.value, r, key);
        if (extra && (!best || r[key].value.length >= best[key].value.length)) { best = r; bestExtra = extra; }
      }
      let wrap = null;
      if (!best) {
        const w = placeWrapped(slot.value, candidates, key);
        if (!w) continue;
        best = w.rec; bestExtra = w.extra; wrap = w.wrap;
      }
      best[prop] = { ...slot.loc, at, ...bestExtra, ...extra, ...(slot.cookieEncoded ? { urlEncoded: true } : {}), ...(wrap ? { wrap } : {}) };
      const ivf = ivFieldOf(best, slots, slot);
      if (ivf) best.ivApply = ivf;
    }
  }

  function correlate(t, records) {
    if (t.op === 'response') {
      const decs = records.filter((r) => r.op === 'decrypt' && r.input && r.input.value).slice(-80);
      return place(t, decs, 'input', 'applyResponse');
    }
    // a pure encoding step (a traced base64 helper: output text == input text) explains nothing -- skip it
    const outs = records.filter((r) => r.output && r.output.value && r.lib !== 'transport' && !(r.input && r.input.value === r.output.value)).slice(-80);
    // A WebSocket message is not an HTTP request: keep its placement apart so it never becomes an apply rule.
    if (t.op === 'websocket') return place(t, outs, 'output', 'applyWebSocket', { url: t.url });
    place(t, outs, 'output', 'apply');
  }

  // Does a captured crypto call already account for this traced value (same location, same endpoint)?
  // `origin` = hook-transport.js origin record {url, loc}. Unexplained ones are the "unknown" rows.
  function isExplained(origin, records) {
    const at = pathOf(origin.url);
    const l = origin.loc || {};
    const same = (a) => !!a && a.in === l.in && (a.path || '') === (l.path || '') && (a.name || '') === (l.name || '') && a.at === at;
    // ...including the field a captured call sends its IV in (a random IV looks like ciphertext, too)
    const ivAt = (r) => (r.ivApply ? { ...r.ivApply, at: (r.apply || r.applyResponse || {}).at } : null);
    return records.some((r) => same(r.apply) || same(r.applyWebSocket) || same(ivAt(r)));
  }

  // A decrypt that is recorded after its response arrived (the page hands the response to a Worker, or decrypts
  // it in a later task) found nothing to match when the response came in: match it against recent responses now.
  function correlateLate(rec, records) {
    if (!rec || rec.op !== 'decrypt' || !rec.input || !rec.input.value || rec.applyResponse) return;
    const responses = records.filter((r) => r.lib === 'transport' && r.op === 'response').slice(-30).reverse();
    for (const t of responses) {
      place(t, [rec], 'input', 'applyResponse');
      if (rec.applyResponse) return;
    }
  }

  window.correlate = correlate;
  window.correlateLate = correlateLate;
  window.isExplained = isExplained;
})();
