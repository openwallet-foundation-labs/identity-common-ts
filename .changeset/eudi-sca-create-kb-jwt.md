---
'@owf/eudi-sca': minor
---

**Breaking:** `createKbJwt` signs the key binding JWT when its context has `signJws` and `signer`, a `SignJwsCallback` and `JwsSigner` of `@owf/jose`, instead of a `signer` function. A key binding JWT without a payload is no longer rejected up front: its missing `iat`, `aud`, `nonce` and `sd_hash` are reported when it is signed.
