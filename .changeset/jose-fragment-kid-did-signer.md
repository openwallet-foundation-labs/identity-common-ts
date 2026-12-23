---
'@owf/jose': patch
---

Signing with a `did` signer accepts a header whose `kid` is a fragment, such as `#key-1`, when `iss` is the DID. Verification already resolves such a `kid` against `iss`, but signing rejected it as naming another key.
