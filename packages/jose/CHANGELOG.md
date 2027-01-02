# @owf/jose

## 0.13.0

### Minor Changes

- 962d500: **Breaking:** the subclasses of `JoseError` and `JoseValidationError` are removed. Every error of `@owf/jose` is a `JoseError`, and the code of its issue says what failed. `@owf/token-status-list` and `@openid4vc/oauth2` only re-export `JoseError`.
  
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

### Patch Changes

- 10c48e8: `zPublicJwk` and `zPublicJwkSet` reject an `AKP` key with its private key `priv`, as they do for the private members of the other key types.
- 447afa3: `calculateJwkThumbprint` computes the thumbprint of an AKP key, such as an ML-DSA key, over `alg`, `kty` and `pub` (RFC 9964 Section 6), where it threw a `JoseValidationError`. `isJwkInSet` finds AKP keys, where it skipped them.
- f9ae252: `signCompactJws`, `signFlattenedJws` and `signGeneralJws` take `encodePayload: false` to sign a payload that is already base64url encoded as it is, such as the `payload` of a JWS in JSON serialization that gets another signature (RFC 7515 section 5.1). The `jws` they return in JSON serialization is typed with its protected header. `decodeJwt` and `parseJws` take `understoodCriticalParameters: 'any'` to decode a token whose `crit` is checked when it is verified.
- 303bed4: The new `didOfDidUrl` gives the DID of a DID URL: everything before its path, query or fragment.
- 95a769e: Signing with a `did` signer accepts a header whose `kid` is a fragment, such as `#key-1`, when `iss` is the DID. Verification already resolves such a `kid` against `iss`, but signing rejected it as naming another key.
- 95a769e: When `iss` is a DID, a `kid` that is a relative DID URL with a path or query, such as `/keys/1` or `?versionId=1#key-1`, is resolved against `iss` like a fragment `kid`. Verification rejected it before. Signing with a `did` signer accepts it the same way. A relative `kid` is only resolved against an `iss` that is a valid DID, not a DID URL.
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
  - @owf/identity-common@0.13.0

## 0.12.0

### Minor Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.

### Patch Changes

- 620dce6: The errors of `assertKeyAllowedForSignatureAlgorithm` and `jwaSignatureAlgorithmsToCoseAlgorithms` escape the control characters of the `alg`, `use`, `key_ops`, `kty` and `crv` they name, and cut them off after 200 characters, with `errorMessageValue` of `@owf/identity-common`. These values come from the token, e.g. the `jwk` header of a DPoP proof, so they can no longer start a line of their own in a log.
- Updated dependencies [a301134]
- Updated dependencies [620dce6]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
  - @owf/identity-common@0.12.0

## 0.9.0

### Patch Changes

- Updated dependencies [ee6339a]
  - @owf/identity-common@0.9.0

## 0.8.0

### Minor Changes

- f6d2c57: Add `signFlattenedJws` and `signGeneralJws` to sign the JSON serializations of a JWS.
- 5d665bb: Add `@owf/jose`: JOSE (JWK, JWA, JWS, JWT and JWE) with strict, schema based parsing and verification. A token type is described with zod schemas, with which `decodeJwt`, `signJwt` and `verifyJwt` validate and type its header and claims. Signing and verification go through `SignJwsCallback` and `VerifyJwsCallback` callbacks that sign or verify the exact bytes the package computed, and encrypting or decrypting a JWE is left to the caller.
- 946d9af: BREAKING: `signCompactJws` and `signJwt` reject a header whose `kid`, `x5c`, `jwk` or `trust_chain` contradicts the signer, or that also identifies a signer of another method, such as a `jwk` next to the `x5c` of an `x5c` signer. `jwsSignerFromHeader` would establish another signer from such a header. A header that leaves the signer's parameters out is still signed.

### Patch Changes

- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [ec2ed51]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @owf/identity-common@0.8.0
