---
'@owf/eudi-sca': minor
---

**Breaking:** `createKbJwt` signs the key binding JWT when its context has `signing: { signJws, signer }`, a `SignJwsCallback` and `JwsSigner` of `@owf/jose`, instead of a `signer` function.
