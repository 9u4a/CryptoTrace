# Extending CryptoTrace

Where to add support for a new target shape. Each row is the one place (or few) to change; add a test
beside the existing ones and, for any `server/` change, rebuild the exe (`node scripts/build-sea.mjs`).

## Symmetric cipher / block mode
- **Server:** `server/src/cipher.mjs` — `symmetricCipher` runs any algorithm Node's OpenSSL exposes
  (`crypto.getCiphers()`), so AES/ARIA/SEED/Camellia/SM4 in cbc/ecb/ctr/gcm usually need no code. AEAD
  (tag + nonce) is gated by `isAead`; add new AEAD names there. The IV is static (`iv: {value, encoding}`),
  glued in front of the ciphertext (`{from: "prefix", length}`), or carried in another field of the same
  message (`{from: "field", in: json|header|query|form, path|name, encoding}`): the cipher reads it through
  the `ctx` that `message.mjs transform` passes, and writes a fresh one on encrypt. `chrome-ext/correlate.js`
  learns the prefix / field placement (byte-level matching) and `config-builder.js` turns it into the spec.
- **Compression:** `compress: "gzip" | "deflate" | "deflate-raw"` on a cipher compresses the plaintext before
  encryption and inflates it after decryption (`node:zlib`, output capped at 8 MiB). `config-builder.js`
  sets it when the captured plaintext starts with a gzip or zlib header (raw deflate can't be detected).
- **Capture → config:** `chrome-ext/config-builder.js` — `cryptojsAlg` / `webcryptoAlg` map a captured
  call to a cipher spec. Add the algorithm/mode name here so exports pick it up.

## JWT signed by the page
`server/src/jwt.mjs` — a cipher `{ "jwt": true | {"alg": "HS256"}, "key": <HMAC secret>, "privateKey": <RS/PS/ES/EdDSA key> }`
on any apply location. Decrypt shows `{"header", "payload", "ct-jwt": {original, prefix?, claims?}}` (a "Bearer "
prefix is kept; `claims` reads exp/nbf/iat against now). An unchanged header and payload send the original token;
a changed one is signed with the configured key, and without one the request is blocked. `alg: "none"` is
never produced. `config-builder.js` makes it from an HMAC whose input is `<b64url header>.<b64url payload>`
(header alg HS256/384/512) and whose output is sent as the token's third part.

## Key derivation (KDF)
`server/src/kdf.mjs` — add a branch to `deriveKey` (pbkdf2/scrypt/hkdf today). `profile.mjs buildCipher`
already routes any `spec.kdf` through it. CryptoJS passphrase mode is the separate `openssl-md5` path.

## EC key agreement (ECDH)
`cipher.mjs ecdhShared(curve, priv, peerPub)` + the `spec.ecdh` branch in `profile.mjs buildCipher`.
Set `spec.ecdh = { curve?, peerPublicKey }` and `spec.key` to our private scalar: the shared secret
(optionally through `spec.kdf`) becomes the symmetric key for `symmetricCipher`. This covers **fixed-key**
ECDH (both sides known). **Per-request ephemeral ECIES** (an ephemeral public key prefixed to each
ciphertext, recipient private key required to decrypt) is not built in — port it as a custom cipher
module (`custom.mjs`): parse the ephemeral point, call `ecdhShared`, derive, then symmetric-decrypt.

## Integrity rule type (token / signature)
`server/src/integrity.mjs` — add a `case` to `computeRule` and the name to `INTEGRITY_TYPES`. If it needs
a key, extend the key check in `profile.mjs validateIntegrity`. Signing primitives live in
`cipher.mjs signData` (RSA-PSS/PKCS1, ECDSA, EdDSA). Rules run on **encrypt**, after ciphers, in order.

An hmac/hash/sign rule may carry `"format"`, a template around the computed value: `"sha256={sig}"`,
`"t={ts},v1={sig}"`. `{sig}` is the value in `outEncoding` (`hex`, `hex-upper`, `base64`, ...); other tokens are
the same as in `input`. A `timestamp`/`nonce` rule with `"target": {"in": "none"}` only sets `{ts}`/`{nonce}`
for later rules (a timestamp that lives inside the signature value).

## Apply location (where ciphertext sits)
`server/src/message.mjs` — add a branch in `transform` (cipher side) and the integrity read/write, and add
the name to `LOCATIONS` in `profile.mjs`. Reuse `queryGet` / `querySetOrAdd` for key=value shapes. For
Scanner insertion points, add a `case` in `burp-ext/.../PlainInsertionPoints.java`.
Built in today: `json` / `body` / `header` / `query` / `form` / `multipart`. `multipart` handles one named
**text** field (`boundaryOf`/`multipartGet`/`multipartSet`); binary file parts travel base64 and are out of
scope. A binary **wire body** needs no new location — give the `in:body` cipher a text `outEncoding`
(base64/hex) and Burp decodes it to raw bytes via the `bodyEncoding` transport flag.
Any apply rule may carry an optional `pathRegex` (tested against the request path, also for its response)
so one profile can hold different strategies for different endpoints on the same host.
`wrap: {encoding, path}` on a rule: the location holds an encoded JSON document with the ciphertext inside,
e.g. `{"in":"json","path":"$.wrapped","wrap":{"encoding":"base64","path":"$.d"}}` for
`{"wrapped": base64('{"d":"<ct>","ts":1}')}`. `encoding` is one name or a layer list (innermost first, as in
`outEncoding`). Decrypt shows the inner document with the plaintext in place; encrypt re-encodes it.
`correlate.js` learns it by peeling up to 4 hex/base64 layers off a value that matched nothing directly.

## Config conflict warnings
`profile.mjs collectWarnings` — non-fatal load-time smells surfaced in the `load` result's `warnings[]`
(Burp logs them). Today it flags an `in:body` rule coexisting with `in:json`/`form`/`multipart` in one
direction (they fight over the same body), unless both carry different `pathRegex` values. Add a check here
for any new footgun.

## Byte encoding
`server/src/encoding.mjs` — add a case to `toBytesOne` / `fromBytesOne` and the name to `ENCODINGS`.
A spec's `inEncoding`/`outEncoding` may be an array to chain encodings (innermost first).

## JSON path feature
`server/src/jsonpath.mjs` — `parsePath` tokenizes; `expand` resolves `[*]`/`..key` against a document.
Mirror non-trivial additions in `burp-ext/.../JsonPaths.java` for insertion points.

## Browser crypto library
`chrome-ext/hook.js` — write an `installX(obj)` (wrap its encrypt/decrypt via `wrap()` so the toString
disguise applies), then append `{ name, detect, install }` to the `LIBS` array. That hooks it both as a
global and inside webpack bundles. Prototype-based libraries (e.g. JSEncrypt) use `trapGlobal` directly.
A library defined by a top-level `function X() {}` (e.g. jsbn `RSAKey`) replaces the global trap without
calling its setter; `LIBS` entries are also found by `sweepGlobals` (DOMContentLoaded, load, and the
webpack poll), so give such a library a `LIBS` entry whose `detect` accepts the constructor itself.
Transport/location capture for fetch/XHR lives in `chrome-ext/hook-transport.js`.

## Custom per-target code
When no built-in fits, port the target's routine into a reviewed module (`node:vm`, not a security
boundary): `module.exports = { encrypt, decrypt }` for a cipher (`custom.mjs loadCustomCipher`) or
`{ sign }` for an integrity signer (`loadCustomSign`). Reference it with `"custom": "path.js"`.

## Session keys captured at runtime
Keys with `source: "session"` + a `capture` rule are filled from live responses — server side in
`profile.mjs setKey` + `engine.mjs key` op; Burp side in `SessionKeys.java`.

## Crypto with no hookable API (0.5.0)
- **Constant signatures**: `chrome-ext/signatures.json` (+ scanner `signatures.js`). Add `{id, name, algo, kind, values}`;
  `kind` is `bytes` (consecutive small literals, e.g. an S-box), `words` (32-bit constants all within 4000 chars, any
  literal form), `text`, `regex` or `alphabet`. Add a test in `chrome-ext/test/signatures.test.mjs` that re-derives the
  constants (or finds them in a real implementation under `samples/public/vendor/`).
- **Unknown ciphertext**: `hook.js` encoding sinks (btoa / Array#join) + `hook-transport.js` origin records; filtering
  in `correlate.js isExplained`. Add a sink by wrapping it and calling `noteSink(name, result)`.
- **Tracing**: `chrome-ext/tracer.js` (shared by the panel and E2E harnesses). Traced calls become an `identify` grid
  in `config-builder.js tracedSpec`; the server picks the combination in `server/src/identify.mjs`. To consider
  another algorithm family, add it to `tracedSpec`'s `algs` (it must be buildable by `symmetricCipher`).
- **SEED**: built in (`server/src/seed.mjs`, Node's OpenSSL has none) as a `createCipheriv` look-alike; other
  non-OpenSSL block ciphers can be added the same way and routed in `symmetricCipher`.

## Coverage lab
`samples/coverage/cases.mjs` holds one case per real-world encryption shape, each with the level CryptoTrace
should reach. `node scripts/coverage.mjs [--only id,id] [--verbose] [--docs]` runs them all in headless Chrome
through the panel pipeline and the crypto server (needs Chrome; `CHROME=<path>` to pick one) and writes
`output/coverage-report.md` (`docs/COVERAGE.md` with `--docs`). Add a case for every new target shape you support,
and for every limit you document. The `apply` location `cookie` (one cookie in the Cookie header, `urlEncoded`
learned at capture) has no Scanner insertion point yet.

## Browser oracle (L4)
For a traced function that no built-in cipher reproduces, the cipher spec carries `oracle: {fn, frame}` (fn =
`name@url:line:col`, registered in the page by `tracer.js register`). Flow: `server/src/engine.mjs handleAsync`
asks for the value -> `main.mjs` writes `{oracle: {...}}` -> `burp-ext ServerClient.oracleSink` ->
`OracleBroker` (off by default, min interval) -> bridge `GET /oracle/next` long-poll -> panel runs
`CryptoTraceTracer.oracleExpression` in the page -> `POST /oracle/result` -> `{oracleResult}` back to the server.
Encrypt only (decrypt shows `ct-keep:`); timeouts: server 8 s < Burp call 12 s. The coverage runner stands in for
Burp + panel with the same `oracleExpression`.
