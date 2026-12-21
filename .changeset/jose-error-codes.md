---
'@owf/jose': minor
'@owf/token-status-list': minor
'@openid4vc/oauth2': minor
---

**Breaking:** the subclasses of `JoseError` and `JoseValidationError` are removed. Every error of `@owf/jose` is a `JoseError`, and the code of its issue says what failed. `@owf/token-status-list` and `@openid4vc/oauth2` only re-export `JoseError`.

| Removed | Catch a `JoseError` with |
| --- | --- |
| `JoseValidationError` | the code of the header, payload or claim that does not validate, e.g. `claim_value_mismatch` at `['sub']` or `expired` at `['exp']`. It is no longer a `ValidationError` of `@owf/identity-common` |
| `JoseParseError` | `invalid_format` at the part that is not well-formed, e.g. `['payload']`, with the `format` |
| `JoseSignatureVerificationError` | `invalid_signature`. What a verification callback threw is its `cause` |
| `JoseAlgorithmNotAllowedError` | `invalid_value` at `['alg']`, or at the member of the key that does not fit the algorithm, e.g. `['jwk', 'crv']`, with the `allowed` values |
| `JoseSignerError` | `key_not_found`, or `claim_value_mismatch` at `['kid']` for a DID in `kid` that is not the DID in `iss` |
| `JoseVerificationError` | one of the three above |
| `JoseNotSupportedError` | `unsupported` |
| `JoseInvalidArgumentError` | `invalid_argument`, with the option as `argument` |

A verification callback that reports a signature as verified without a usable `signerJwk` throws an `invalid_argument` error for `verifyJwsCallback` instead of a signature that does not verify. `decodeBase64UrlJsonObject` and `decodeBase64UrlBytes` take the path of the part as an optional third argument.
