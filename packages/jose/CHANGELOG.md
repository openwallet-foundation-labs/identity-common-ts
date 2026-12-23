# @owf/jose

## 0.13.0

### Patch Changes

- 303bed4: The new `didOfDidUrl` gives the DID of a DID URL: everything before its path, query or fragment.
- 95a769e: Signing with a `did` signer accepts a header whose `kid` is a fragment, such as `#key-1`, when `iss` is the DID. Verification already resolves such a `kid` against `iss`, but signing rejected it as naming another key.
- 95a769e: When `iss` is a DID, a `kid` that is a relative DID URL with a path or query, such as `/keys/1` or `?versionId=1#key-1`, is resolved against `iss` like a fragment `kid`. Verification rejected it before. Signing with a `did` signer accepts it the same way. A relative `kid` is only resolved against an `iss` that is a valid DID, not a DID URL.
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
