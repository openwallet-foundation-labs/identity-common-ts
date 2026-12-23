---
"@owf/cose": patch
"@owf/mdoc": patch
---

Logging a COSE or mdoc structure no longer prints its complete byte strings. `console.log` in Node.js and `JSON.stringify` show the fields of a `CborStructure`, such as `Sign1`, `CoseKey` or `IssuerSigned`, with a byte string as its length and first bytes: `Uint8Array(64) 41664cd7f055a945…`. The private key parameters `d`, `k` and `priv` of a `CoseKey` are shown as `[redacted]`. A `DataItem` and the byte strings of a `TypedMap` are shown as their length.

The output of `JSON.stringify` is only for logging and can't be decoded again. Use `encode()` to store or send a structure.
