// Integrity recompute: an edited + re-encrypted request must still pass the target's own
// integrity check (an HMAC/hash token, a timestamp, a nonce, or a custom signature). Each rule
// computes a value over the FINAL message and writes it to a target field; message.mjs runs these
// on the encrypt direction only, after ciphers + body reserialization, in config order so a
// timestamp/nonce rule can feed a later hmac's {ts}/{nonce}.
import crypto from 'node:crypto';
import { fromBytes } from './encoding.mjs';
import { signData } from './cipher.mjs';

export const INTEGRITY_TYPES = new Set(['hmac', 'hash', 'sign', 'timestamp', 'nonce', 'custom']);

/** A digest as some page wrote it, read every way it could be: [{encoding, bytes}]. */
export function digestReadings(text) {
  const s = String(text || '').trim();
  const out = [];
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
    out.push({ encoding: /[A-F]/.test(s) && !/[a-f]/.test(s) ? 'hex-upper' : 'hex', bytes: Buffer.from(s, 'hex') });
  }
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(s)) out.push({ encoding: 'base64', bytes: Buffer.from(s, 'base64') });
  if (/^[A-Za-z0-9_-]+$/.test(s) && /[-_]/.test(s)) out.push({ encoding: 'base64url', bytes: Buffer.from(s, 'base64url') });
  return out;
}

// Replace {token} references against the current message via read(kind, key) and prior state.
// {sig} is the value just computed (only inside a rule's "format").
export function resolveTemplate(tpl, read, state) {
  return String(tpl).replace(/\{([^}]+)\}/g, (_, token) => {
    const i = token.indexOf(':');
    const kind = i < 0 ? token.trim() : token.slice(0, i).trim();
    const key = i < 0 ? null : token.slice(i + 1).trim();
    if (kind === 'ts') return state.ts ?? '';
    if (kind === 'nonce') return state.nonce ?? '';
    if (kind === 'sig') return state.sig ?? '';
    return read(kind, key);
  });
}

function timestamp(format) {
  const now = Date.now();
  if (format === 's') return String(Math.floor(now / 1000));
  if (format === 'iso') return new Date(now).toISOString();
  return String(now); // ms (default)
}

// The written value: the signature alone, or the rule's "format" around it, e.g. "sha256={sig}" or
// "t={ts},v1={sig}" (a signature header that carries a prefix, a version tag or the signed timestamp).
function formatted(rule, sig, read, state) {
  if (!rule.format) return sig;
  return resolveTemplate(rule.format, read, { ...state, sig });
}

// Compute one rule's value and update state. ctx = { read, keyStore, state, loadCustom }.
export function computeRule(rule, ctx) {
  const { read, keyStore, state } = ctx;
  switch (rule.type) {
    case 'timestamp': {
      state.ts = timestamp(rule.format);
      return state.ts;
    }
    case 'nonce': {
      // encoding "uuid": a random (v4) UUID instead of encoded bytes
      state.nonce = rule.encoding === 'uuid' ? crypto.randomUUID() : fromBytes(crypto.randomBytes(rule.bytes || 16), rule.encoding || 'hex');
      return state.nonce;
    }
    case 'hash': {
      const input = resolveTemplate(rule.input ?? '{body}', read, state);
      return formatted(rule, fromBytes(crypto.createHash((rule.alg || 'sha256').toLowerCase()).update(input, 'utf8').digest(), rule.outEncoding || 'hex'), read, state);
    }
    case 'hmac': {
      const key = keyStore[rule.key];
      if (!key) throw new Error(`hmac integrity: unknown key "${rule.key}"`);
      const input = resolveTemplate(rule.input ?? '{body}', read, state);
      return formatted(rule, fromBytes(crypto.createHmac((rule.alg || 'sha256').toLowerCase(), key).update(input, 'utf8').digest(), rule.outEncoding || 'hex'), read, state);
    }
    case 'sign': {
      const key = keyStore[rule.key];
      if (!key) throw new Error(`sign integrity: unknown key "${rule.key}"`);
      const input = resolveTemplate(rule.input ?? '{body}', read, state);
      const alg = (rule.alg || 'sha256').toLowerCase();
      const sig = signData(alg === 'none' ? null : alg, key, Buffer.from(input, 'utf8'), { padding: rule.padding, saltLength: rule.saltLength });
      return formatted(rule, fromBytes(sig, rule.outEncoding || 'base64'), read, state);
    }
    case 'custom': {
      const sign = ctx.loadCustom(rule);
      const input = resolveTemplate(rule.input ?? '{body}', read, state);
      return String(sign({ input }));
    }
    default:
      throw new Error(`unknown integrity type "${rule.type}"`);
  }
}
