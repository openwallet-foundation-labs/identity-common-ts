---
'@owf/jose': minor
'@openid4vc/oauth2': minor
---

Add experimental support for a JWE with HPKE integrated encryption, such as `HPKE-0` (draft-ietf-jose-hpke-encrypt-22 Section 5). `zCompactJwe` and `decodeJwtHeader` accept it, and `isHpkeIntegratedEncryptionAlgorithm` returns whether an `alg` is for it.

**Breaking:** A `JweEncryptor` has either an `enc` or an HPKE `info`, so an `encryptJwe` callback has to check that `enc` is defined. `decodeJwtHeader` throws a `JoseError` with `invalid_format` for a JWE without HPKE that has no initialization vector or authentication tag.
