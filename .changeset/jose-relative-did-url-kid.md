---
'@owf/jose': patch
---

When `iss` is a DID, a `kid` that is a relative DID URL with a path or query, such as `/keys/1` or `?versionId=1#key-1`, is resolved against `iss` like a fragment `kid`. Verification rejected it before. Signing with a `did` signer accepts it the same way. A relative `kid` is only resolved against an `iss` that is a valid DID, not a DID URL.
