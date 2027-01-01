---
"@owf/jose": minor
"@owf/eudi-jades": minor
"@sd-jwt/core": minor
"@openid4vc/oauth2": minor
"@openid4vc/openid4vci": minor
"@openid4vc/openid4vp": minor
---

`zJwk` and `zPublicJwk` validate an `EC`, `OKP`, `RSA`, `oct` or `AKP` key against the parameters of its key type (RFC 7518 Section 6, RFC 8037 Section 2, RFC 8812 Section 3.1, RFC 9964 Sections 3 to 5), as `CoseKey` of `@owf/cose` does. A key with another `kty`, curve or AKP `alg` is still accepted.

**Breaking:** these keys were accepted and are now rejected, for example in a `jwk` header, a `cnf` claim, the `attested_keys` of a key attestation, the encryption keys of a credential request or issuer metadata, or as the `signerJwk` a verification callback returns:

- a key without a required member: `crv` and `x` for `EC` and `OKP`, also `y` for a known `EC` curve, `n` and `e` for `RSA`, `k` for `oct`, `alg` and `pub` for `AKP`
- a key parameter that is not unpadded base64url
- an `EC` key with an `OKP` curve, or the other way around
- an `x`, `y`, `d`, `pub` or `priv` that is not as long as the curve or the ML-DSA algorithm requires. Keep the leading zeros of `x`, `y` and `d`
- an `RSA` parameter with leading zero bytes, an `RSA` private key with only some of `d`, `p`, `q`, `dp`, `dq` and `qi` other than `d` alone, or an incomplete or empty `oth`

`zJwkSet` and `zPublicJwkSet` leave such a key out of `keys` instead of rejecting the set (RFC 7517 Section 5). `zJwk` has a refinement, so extend it with `safeExtend` instead of `extend` when you overwrite a member.
