---
'@sd-jwt/core': minor
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** SD-JWTs are signed and verified through `@owf/jose`. The `signer`, `verifier`, `kbSigner`, `kbVerifier` and `statusVerifier` options are replaced by the `SignJwsCallback` and `VerifyJwsCallback` options `signJws` and `verifyJws`, with `keyBinding.signJws`, `keyBinding.verifyJws` and `status.verifyJws` to use other callbacks for the key binding JWT and the Status List Token. The callbacks sign or verify the signing input and report the public key they used, so a string signer and verifier can be wrapped:

```ts
const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({ signature: await signer(signingInput), signerJwk: publicJwk })
const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
  (await verifier(signingInput, signature)) ? { verified: true, signerJwk: publicJwk } : { verified: false }
```

**Breaking:** `SdJwtGeneralJsonInstance.issue` takes `{ signatures: [{ signer, header? }] }` with a `JwsSigner`, instead of `sigs` with a signer function, `alg` and `kid`. Like `SdJwtInstance.issue`, it rejects claims and headers that `verify` would reject, such as a selectively disclosable `exp` that is not a number. `issue` takes an optional `signer` too (`SdJwtIssueOptions`), whose `kid`, `jwk`, `x5c` or `trust_chain` is added to the header, and `present` takes one as `kb.signer`; both default to a `custom` signer with `signAlg` or `keyBinding.signAlg`. `verify` returns the verified `signer`.

**Breaking:** `Jwt`, `KbJwt`, `SdJwt`, `SdJwtInstance` and `SdJwtVcInstance` are generic over zod schemas instead of types. The JWT classes and `decodeJwt` take a `headerSchema` and `payloadSchema`, and the instances a `headerSchema` and `decodedPayloadSchema`, with which they validate and type what they issue and verify. `zSdJwtHeader`, `zSdJwtPayload`, `zSdJwtDecodedPayload`, `zKbJwtHeader`, `zKbJwtPayload`, `zSdJwtVcHeader`, `zSdJwtVcPayload` and `zSdJwtVcDecodedPayload` are exported to compose them from.

**Breaking:** decoding and verifying a JWT raises the `@owf/jose` errors (`JoseParseError`, `JoseVerificationError` and their subclasses) instead of an `SdJwtError`, and `SdJwtError` extends `IdentityError` of `@owf/identity-common`. A claim that does not verify, such as an `expectedIssuer` or `expectedVct` that does not match, throws a `JoseValidationError` with a `claim_missing` or `claim_value_mismatch` issue. `JwtTimeClaimError` extends `JoseValidationError` instead of `SdJwtError`, with the same `code` and `details` and the issues of the claims. `safeVerify` classifies the `@owf/jose` errors, which have no `code`, by their class and the code of their first issue.

**Breaking:** the `Signer`, `SignerSync`, `Verifier`, `VerifierSync`, `KbVerifier` and `JwtPayload` types, `validateJwtPayload` (use `verifyJwtClaims` of `@owf/jose`) and the `skipJwtClaimValidation` option are removed, and `VerifierOptions` no longer accepts arbitrary options. `Jwt.sign`, `Jwt.verify`, `KbJwt.verifyKb` and `GeneralJson.addSignature` take the `@owf/jose` callbacks in an options object. `KbJwt.verifyKb` takes the `cnf` claim of the SD-JWT instead of its `payload`. `Jwt.verify` takes the options of `verifyJwt` of `@owf/jose`, such as `now` instead of `currentDate`, with its 30 second default clock skew, and the `Jwt` constructor no longer takes `signature` or `encoded`.

**Breaking:** `present`, `getPresentDisclosures`, `keys`, `presentableKeys` and `getClaims` of `SdJwt` take an options object `{ hasher, allowedHashAlgorithms? }` (`SdJwtHashOptions`) instead of the `hasher`, and `SdJwt.fromEncode`, `SdJwt.decodeSdJwt` and the functions `decodeSdJwt`, `decodeSdJwtSync`, `getClaims`, `getClaimsSync`, `present`, `presentSync`, `presentableKeys`, `presentableKeysSync`, `unpack` and `unpackSync` take the `hasher` in their options (`SdJwtHashSyncOptions` for the sync ones): `sdjwt.present(frame, hasher)` → `sdjwt.present(frame, { hasher })`, `SdJwt.fromEncode(encoded, hasher)` → `SdJwt.fromEncode(encoded, { hasher })`, `decodeSdJwt(encoded, hasher)` → `decodeSdJwt(encoded, { hasher })`, `getClaims(payload, disclosures, hasher)` → `getClaims(payload, disclosures, { hasher })` and `present(encoded, frame, hasher)` → `present(encoded, frame, { hasher })`. `getSdAlgAndPayload` takes the allowed algorithms as `{ allowedHashAlgorithms }`.

**Breaking:** the options of the key binding JWT and the Status List Token are grouped in `keyBinding` and `status`:

- `kbSignAlg` → `keyBinding.signAlg`
- `keyBindingNonce` → `keyBinding.nonce`, `expectedKeyBindingAudience` → `keyBinding.expectedAudience`, `keyBindingMaxAgeSeconds` → `keyBinding.maxAgeSeconds` and `allowedKeyBindingAlgorithms` → `keyBinding.allowedAlgorithms` of `verify` and `safeVerify`
- `statusListFetcher` → `status.fetchStatusList`, `statusValidator` → `status.checkStatusValue` (`StatusValidator` → `StatusValueChecker`, `StatusValidatorContext` → `StatusValueCheckContext`) and `maxStatusListDecompressedBytes` → `status.maxDecompressedBytes` of `SdJwtVcConfig`
- `disableStatusVerification` of `verify` → `status.disableValidation` of `SdJwtVcInstance.verify`

**Breaking:** `SdJwtVcInstance` and `SdJwtVcConfig` no longer take a type parameter for custom verification options, as `status.verifyJws` does not get the verification options: pass the key of the status list issuer to `verify` as `status: { signer }` instead.

Verification is stricter:

- `alg: none` in any casing and symmetric algorithms (unless `allowSymmetricAlgorithms` is set) are rejected. A `crit` header parameter is rejected with a `JoseValidationError` with an `unsupported_crit` issue, unless it is listed in the new `understoodCriticalParameters` option.
- The key binding JWT must be signed with the key the `cnf` claim names by `jwk`, `jkt` or `kid`, so key binding fails for an SD-JWT without such a `cnf`.
- A key binding JWT without `iat`, `aud`, `nonce` or `sd_hash`, or with an empty one, can no longer be decoded. An empty `_sd_alg` or digest in `_sd` is rejected too.
- A DID signer of the issuer-signed JWT must match `iss`, also when `iss` is selectively disclosed, and the issuer-signed JWT must not have `typ` `kb+jwt`.
- `allowedDisclosureHashAlgorithms` also applies when verifying, and `safeVerify` rejects reserved claim names like `verify` does.

`safeVerify` classifies an error thrown by a verification callback by the code the callback set, or as `UNKNOWN_ERROR`, for the issuer-signed JWT and the Key Binding JWT alike. It no longer reads the issues of a token the callback verified itself. A Key Binding JWT that doesn't decode has its issues under `kbJwt`, with the code `KEY_BINDING_SIGNATURE_INVALID`. A disclosure that isn't referenced gives `INVALID_SD_JWT`.
