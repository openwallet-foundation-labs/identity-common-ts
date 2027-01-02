# @openid4vc/openid4vci

## 0.13.0

### Minor Changes

- e68f29c: The `uri` of the `logo` and `background_image` objects in the `display` of `CredentialIssuerMetadata` and its credential configurations is required, as in OpenID4VCI 1.0 Section 12.2.4. An image without a `uri` is removed when metadata is parsed or created, so metadata of issuers that omit it is still accepted. The `url` of the issuer `logo` in draft 11 metadata is now also available as `uri`.
  
  **Breaking:** `uri` is required in the types, so pass it for every image in the metadata of your issuer, or leave out the image. Images with only a `url` in metadata of draft 13 and later are removed, so read `logo.uri` instead of `logo.url`.
- 5bb8dc6: `Openid4vciIssuer.verifyCredentialRequestJwtProof` and `Openid4vciIssuer.verifyCredentialRequestAttestationProof` require a `credentialConfiguration` and verify the proof against it (OpenID4VCI 1.0 Section 12.2.4): the proof type must be in `proof_types_supported`, the proof `alg` in its `proof_signing_alg_values_supported` (Appendix F.1), and the proof key binding method in `cryptographic_binding_methods_supported` (a `jwk` key matches `jwk` or `cose_key`, a DID matches `did:<method>`). `key_attestations_required` of the proof type is used when `keyAttestationsRequired` is not passed. A proof key of another method (`x5c`, `federation`, `custom`) is rejected when binding methods are advertised. A check is skipped when its field is absent from the credential configuration. A failed check throws an `Oauth2ServerErrorResponseError` with `invalid_proof`, with the values from the proof escaped in its `error_description`.
  
  **Breaking:** `credentialConfiguration` is required. Pass the credential configuration the request is for, for example `parseCredentialRequest(...).credentialConfiguration` or the configuration of the `credential_identifier`. Passing `{}` skips the checks.

### Patch Changes

- b60103d: Add `validateHaipIssuerMetadata` to `@openid4vc/openid4vci`, and `validateHaipAuthorizationRequest` and `validateHaipClientMetadata` to `@openid4vc/openid4vp`. They check issuer and authorization server metadata, a resolved authorization request, and verifier metadata against the requirements of HAIP 1.0 and return every deviation.
- a69fc72: `Oauth2Client.createAuthorizationRequestUrl` (when it uses PAR) and `Oauth2Client.sendAuthorizationChallengeRequest` now retry once with the challenge of the server after a `use_attestation_challenge` error, as the token request already did. They return the most recent challenge of the server as `attestationChallenge`, and so does `Oauth2Client.initiateAuthorization`. `Openid4vciClient.initiateAuthorization` returns it as `walletAttestation.attestationChallenge` for the `Oauth2Redirect` flow, unless the interactive authorization endpoint is used. The three `Oauth2Client` methods accept an `attestationChallenge` to use for the first request.
  
  These two requests are retried once for each of the `use_dpop_nonce` and `use_attestation_challenge` errors, with the latest DPoP nonce and challenge of the server. As before, `use_dpop_nonce` is only retried when the `dpop` option is passed.
  
  `clientAuthenticationClientAttestationJwtDpop` no longer drops the DPoP nonce when it replaces the DPoP proof of a request, so the retry after a `use_dpop_nonce` error works. When the request has a DPoP nonce, it is used instead of a client attestation challenge (Attestation-Based Client Authentication draft 12 Section 5.2).
- 05ba84a: `fetchCredentialIssuerMetadata` and `resolveIssuerMetadata` keep the trailing slash of a credential issuer such as `https://issuer.example/tenant/` in the well-known URL, as in OpenID4VCI 1.0 Section 12.2.2. It was removed, so the metadata of issuers that only publish it at the URL with the slash was not found. The URL without the slash is still tried after it, also when the URL with the slash returns an error response or a page that is not metadata, e.g. a 403 or an HTML page. Metadata at the URL with the slash that does not validate, or names another credential issuer, is an error. An error response or metadata that does not validate at the URL without the slash is thrown. If no URL works, the first error is thrown.
- a198d9e: `Openid4vciClient` can use the authorization code flow for a credential offer without `grants`, or with an empty `grants` object, when the metadata of the authorization server supports the `authorization_code` grant, as in OpenID4VCI 1.0 Section 4.1.1. It threw that the offer does not include the grant. An offer with only other grants is still rejected.
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
- Updated dependencies [10c48e8]
- Updated dependencies [447afa3]
- Updated dependencies [f9ae252]
- Updated dependencies [962d500]
- Updated dependencies [303bed4]
- Updated dependencies [95a769e]
- Updated dependencies [95a769e]
- Updated dependencies [a69fc72]
- Updated dependencies [d29dd93]
  - @owf/identity-common@0.13.0
  - @owf/jose@0.13.0
  - @openid4vc/oauth2@0.13.0
  - @openid4vc/utils@0.13.0

## 0.12.0

### Minor Changes

- d1219be: `Openid4vciIssuer.parseCredentialRequest` rejects a credential request whose `proofs` array is larger than the `batch_size` of the `batch_credential_issuance` in the credential issuer metadata, or that has more than one key proof when the metadata has no `batch_credential_issuance` (OpenID4VCI 1.0 Section 12.2.4), with an `invalid_credential_request` error. Before, only the client checked this. The credential issuer metadata schema now also requires `batch_size` to be an integer of 2 or greater, as the same section says.
  
  **Breaking:** an issuer that accepts more than one key proof per credential request must advertise it with `batch_credential_issuance.batch_size` in its credential issuer metadata, set to the largest number of proofs it accepts. Credential issuer metadata with a `batch_size` that is not an integer of 2 or greater no longer parses.

### Patch Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.
- d1219be: The `error_description` of these errors no longer contains a value of the request, as RFC 6749 Section 5.2 only allows printable ASCII without `"` and `\` in it:
  
  - `parseJarRequest` and `verifyJarRequest`: the `request_uri` in the `invalid_request_uri` error when fetching it fails.
  - `verifyJarRequest`: the `typ` header in the `invalid_request_object` error for a request object with another `typ`. The expected values are no longer in `"` either.
  - `Openid4vciIssuer.parseCredentialRequest`: the `credential_configuration_id` in the `unknown_credential_configuration` error.
- d1219be: The `error_description` of the `invalid_request` error for a request that does not validate is now one line, as RFC 6749 Section 5.2 doesn't allow line breaks and quotes in it. The validation issues are still in the error message. This applies to `parseAccessTokenRequest`, `parsePushedAuthorizationRequest` and `parseAuthorizationChallengeRequest` of `Oauth2AuthorizationServer`, and `parseInteractiveAuthorizationRequest` of `Openid4vciIssuer`. The new `Oauth2ServerErrorResponseError.fromValidationIssues` creates such an error.
- 5cae772: `fetchCredentialIssuerMetadata` and `Openid4vciClient.resolveIssuerMetadata` accept signed credential issuer metadata that is signed with a DID again, such as the did:web of the credential issuer
- 1276382: When credential issuer metadata is transformed to OpenID4VCI Draft 11 `credentials_supported`, the `background_image` of a display entry is kept as `background_image` with its `uri` copied to `url`. It replaced the `logo` before.
- 1c36ed7: `fetchAuthorizationServerMetadata` and `fetchCredentialIssuerMetadata` try the next well-known URL again when the request to the first one fails, e.g. because a CORS policy blocks it. They threw since every error of a fetch is an `IdentityError`.
- Updated dependencies [a301134]
- Updated dependencies [620dce6]
- Updated dependencies [620dce6]
- Updated dependencies [620dce6]
- Updated dependencies [1478c7f]
- Updated dependencies [d1219be]
- Updated dependencies [d1219be]
- Updated dependencies [d1219be]
- Updated dependencies [d1219be]
- Updated dependencies [1c36ed7]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
- Updated dependencies [1c36ed7]
  - @owf/identity-common@0.12.0
  - @owf/jose@0.12.0
  - @openid4vc/oauth2@0.12.0
  - @openid4vc/utils@0.12.0

## 0.11.0

### Patch Changes

- 9087be0: `Openid4vciClient.initiateAuthorization` and `Openid4vciClient.createAuthorizationRequestUrlFromOffer` now send the `state` option in the authorization challenge, pushed authorization and authorization requests. Before, `state` was only sent to the interactive authorization endpoint and dropped in the other flows, so the authorization response could not be checked against it.
- Updated dependencies [ee6339a]
- Updated dependencies [d8e50fd]
- Updated dependencies [3f52fb9]
- Updated dependencies [b0c4ff1]
  - @owf/identity-common@0.9.0
  - @openid4vc/oauth2@0.11.0
  - @owf/jose@0.9.0
  - @openid4vc/utils@0.11.0

## 0.10.0

### Minor Changes

- c3e5919: `verifyClientAttestationJwt` and `verifyKeyAttestationJwt` reject an attestation signed with a `jwk` signer. This also applies to `Oauth2AuthorizationServer.verifyClientAttestation`, the verification of authorization, pushed authorization and access token requests, `Openid4vciIssuer.verifyWalletAttestation`, and the issuer's verification of `jwt` and `attestation` proofs. The signer was taken from the attestation's own header, and `verifyJws` has to accept such keys for DPoP, PoP and proof JWTs, so a client could attest itself and a wallet could attest its own keys, for example to meet `key_attestations_required` (OpenID4VCI 1.0 Appendix D).
  
  An attestation signed with a `did` signer is still passed to `verifyJws`, which must check that the DID belongs to an attester it trusts. Resolving the DID is not enough: anyone can create a did:jwk or did:key, or host a did:web.
  
  **Breaking:** the attester must be identified by `x5c`, a federation `trust_chain`, a DID, or another `kid` that `verifyJws` resolves, and `verifyJws` decides whether it trusts it, for example by validating the `x5c` chain or by checking the DID against a list of trusted attesters. Sign attestations with one of these signers instead of a `jwk` header.
- 0060df2: **Breaking:** `Oauth2Error`, `Openid4vciError` and `Openid4vcBaseError` extend `IdentityError` of `@owf/identity-common`. Their `name` is their class name. `Oauth2Error` and `Openid4vciError` no longer append the message of their `cause`.
- 0060df2: Every JWT verification takes `now` and `allowedSkewInSeconds` (30 seconds by default), and `Oauth2ResourceServer`, `Openid4vciIssuer`, `Openid4vciClient`, `Openid4vpClient` and `Openid4vpVerifier` take a default `allowedSkewInSeconds`. Key attestations and JAR request objects are verified at the `now` passed in.
  
  DPoP proofs: `maxProofAgeSeconds` allows the skew, an `iat` in the future is always rejected, `assertJtiUniqueness` runs after the signature check, and the `JoseValidationError` of a failed claim is the `cause` of the error response.
  
  A `JoseInvalidArgumentError`, e.g. for a negative skew, is thrown as is instead of as an error response. An expired OpenID4VP request object gives `invalid_request_object`.
  
  A `typ` is accepted in any casing and with the `application/` prefix (RFC 7515 Section 4.1.9). Compare it with `isJwtTyp` of `@owf/identity-common`.
- 0060df2: Schema issues have the codes of `@owf/identity-common`, such as `missing_value` or `invalid_format`, instead of `invalid_value`.
  
  **Breaking:** values the specifications don't allow to be empty are rejected when empty, e.g. `client_id`, `nonce`, `c_nonce`, `pre-authorized_code`, `vct`, `access_token` and `jti`. `dpop_signing_alg_values_supported` rejects `none` (RFC 9449 Section 4.2).
- 0f663bf: Every request reads its response within the new `fetchLimits` of `CallbackContext` (see `FetchLimits` of `@owf/identity-common`), 10 MiB per response by default. Before, a response of any size was read, also to put its body in an `InvalidFetchResponseError`. The `fetch` callback gets what is requested as its third argument, an `Openid4vcFetchType` such as `{ type: 'accessTokenRequest' }`, `{ type: 'credentialRequest' }` or `{ type: 'jwks' }`, so it can apply its own policy per type. The functions that take a `fetch` option, such as `resolveCredentialOffer`, `requestNonce`, `fetchClientMetadata` and `fetchJarRequestObject`, take `fetchLimits` next to it, and `resourceRequest` takes the `type` of what it requests.
  
  **Breaking:** `createFetcher(callbacks, type)` and `createZodFetcher(callbacks, type)` of `@openid4vc/utils` take the `fetch` and `fetchLimits` of the callbacks and the type of the request, instead of a `fetch`, and the fetch they return takes a `string` URL. `fetchWellKnownMetadata` of `@openid4vc/oauth2` requires the `type` option, `'authorizationServerMetadata'` or `'credentialIssuerMetadata'`. `Fetch` is the `FetchCallback` of `@owf/identity-common`, which the global `fetch` still satisfies. A successful response of an unexpected content type throws the `IdentityCommonError` of `@owf/identity-common` instead of an `InvalidFetchResponseError`.
- 0060df2: **Breaking:** JWT handling is built on `@owf/jose`. `@openid4vc/oauth2` no longer exports its JWK, JWA, JWS and JWT helpers:
  
  | Removed from `@openid4vc/oauth2` | Import from `@owf/jose` |
  | --- | --- |
  | `decodeJwt`, `decodeJwtHeader`, `verifyJwt`, `DecodeJwtOptions`, `DecodeJwtResult`, `Jwk`, `JwkSet`, `zJwk`, `zJwkSet`, `JwtHeader`, `JwtPayload`, `zJwtHeader`, `zJwtPayload`, `zCompactJwt`, `zCompactJwe`, `JweEncryptor`, `calculateJwkThumbprint`, `CalculateJwkThumbprintOptions` | the same names |
  | `DecodeJwtHeaderResult` | `ReturnType<typeof decodeJwtHeader>` |
  | `jwtHeaderFromJwtSigner` | `jwsHeaderFromSigner` |
  | `jwtSignerFromJwt({ header, payload })` | `jwsSignerFromHeader({ header, issuer: payload.iss })` |
  | `JwtSigner`, `JwtSignerCustom`, `JwtSignerDid`, `JwtSignerJwk`, `JwtSignerWithJwk`, `JwtSignerX5c` | `JwsSigner`, `JwsSignerCustom`, `JwsSignerDid`, `JwsSignerJwk`, `JwsSignerWithJwk`, `JwsSignerX5c` |
  | `zAlgValueNotNone` | `zJwsAlg` |
  | `jwaSignatureAlgorithmToFullySpecifiedCoseAlgorithm`, `fullySpecifiedCoseAlgorithmToJwaSignatureAlgorithm` | `jwaSignatureAlgorithmToCoseAlgorithm`, `coseAlgorithmToJwaSignatureAlgorithm` |
  | `jwaSignatureAlgorithmArrayToFullySpecifiedCoseAlgorithmArray`, `fullySpecifiedCoseAlgorithmArrayToJwaSignatureAlgorithmArray` | `jwaSignatureAlgorithmsToCoseAlgorithms`, `coseAlgorithmsToJwaSignatureAlgorithms` |
  
  **Breaking:** the `CallbackContext` callbacks `signJwt` and `verifyJwt` are replaced by `signJws` and `verifyJws` (`SignJwsCallback`, `VerifyJwsCallback`). They sign or verify the signing input and return the public key they used. `hash` is a `Hasher` of `@owf/identity-common` that gets the algorithm as `'sha-256'`. The `HashAlgorithm` enum and `HashCallback` type are removed.
  
  **Breaking:** `verifyJwt` takes `jwt` (compact or decoded), `verifyJwsCallback` and `skewSeconds`. `checkExpirationTime`, `checkNotBefore` and `checkIssuedAt` replace `skipTimeBasedValidation`.
  
  **Breaking:** JWTs are verified more strictly. The default skew is 30 seconds instead of 0, also for client attestations. A token issued in the future, a token at its `exp`, a missing `aud` when one is expected, `none`, `HS256`/`HS384`/`HS512` and miscased algorithms are rejected. A header must identify its signer in one way only, and a DID in `kid` must be the `iss`. The JWKS no longer falls back to its only key for an unknown `kid`. Parts that are not base64url, private keys in `jwk` or `cnf.jwk`, and a `crit` that is not understood are rejected.
- 0060df2: **Breaking:** `@openid4vc/utils` drops its copies of the `@owf/identity-common` helpers, `ValidationError`, `zNumericDate` and its `buffer` dependency:
  
  | Removed from `@openid4vc/utils` | Use from `@owf/identity-common` |
  | --- | --- |
  | `decodeUtf8String`, `encodeToUtf8String` | `stringToBytes`, `bytesToString` |
  | `encodeToBase64Url`, `encodeToBase64` | `base64url.encode`, `base64.encode` |
  | `decodeBase64` | `base64.decode` or `base64url.decode` |
  | `dateToSeconds` | `dateToSeconds` |
  | `OrPromise`, `isJwtTyp`, `zTyp`, `parseWithErrorHandling`, `BaseSchema`, `ValidationError`, `zNumericDate` | the same names |
  
  **Breaking:** the `@openid4vc` packages throw the `ValidationError` of `@owf/identity-common`, with `issues` instead of `zodError`. `formatZodError` is removed. The `result` of a `ZodFetcher` and the `*Result` fields of the `@openid4vc/openid4vci` responses are a `SchemaParseResult` with `issues`.
  
  The packages no longer call `z.config` on import.
- c3e5919: `resolveOpenid4vpAuthorizationRequest` and `verifyJarRequest` reject the request object of a `pre-registered` client when it is signed with a `jwk` or `did` signer, and `Openid4vpAuthorizationRequestError` reports a `pre-registered` client as not authenticated (`isClientAuthenticated` is `false`, `client` is `undefined`). The keys and the `response_uri` of a pre-registered client are registered with the wallet (OpenID4VP 1.0 Section 5.9), which the library cannot check: anyone could sign a request for any `client_id` with a key of their own, and the client was reported as authenticated. For the same reason, `fetchCredentialIssuerMetadata` and `Openid4vciClient.resolveIssuerMetadata` reject signed credential issuer metadata that is signed with a `jwk` or `did` signer (OpenID4VCI 1.0 Section 12.2.3).
  
  **Breaking:** sign the request objects of pre-registered clients with a `kid` that `verifyJws` resolves to a registered key, or with `x5c`. Sign credential issuer metadata with a `kid`, `x5c` or a federation `trust_chain`. Check the registration of a pre-registered client yourself before sending it an error response.

### Patch Changes

- 25c7506: Proofs of possession are only accepted for a limited time, so a captured one can no longer be replayed indefinitely:
  
  - `verifyDpopJwt`, and the DPoP checks of `verifyAuthorizationRequest`, `verifyPushedAuthorizationRequest`, the access token request verification and `verifyResourceRequest`, reject a DPoP proof whose `iat` is more than 300 seconds ago unless `maxProofAgeSeconds` allows more (RFC 9449 Section 11.1). Before, a proof without `maxProofAgeSeconds` was valid forever. `expectedNonce` is now accepted by all of them, so a server can require its nonce for authorization and resource requests too (RFC 9449 Section 8).
  - `verifyClientAttestationPopJwt` requires the `iat` of a client attestation PoP (draft-ietf-oauth-attestation-based-client-auth-09 Section 5.2) and rejects one older than 300 seconds. `verifyClientAttestation` and the client attestation options of the authorization and access token request verification accept `expectedChallenge`, so a server can enforce the challenge it issued (Section 6).
  - `verifyCredentialRequestJwtProof` rejects a `jwt` proof whose `iat` is more than 300 seconds ago (OpenID4VCI 1.0 Appendix F.4).
- 755e2eb: `InvalidFetchResponseError` no longer puts the response body into its message, and `createZodFetcher` throws it without quoting the body when a response is not valid JSON. The fetched URL can be chosen by whoever sent a request, such as a `credential_offer_uri`, and the message could return the first 1000 characters of an internal endpoint's response to them. The body stays available as `textResponse`.
  
  `resolveCredentialOffer` only fetches a `credential_offer_uri` that is an https URL (OpenID4VCI 1.0 Section 4.1). `resolveOpenid4vpAuthorizationRequest` fetches the `client_metadata_uri` with `callbacks.fetch` instead of the global `fetch`, so a wallet that restricts the URLs it requests also restricts this one, and `zClientMetadata` only accepts an https `jwks_uri`. `zDataUrl` only accepts a string that starts with `data:`, so `logo_uri` and the display images of credential issuer metadata no longer accept, for example, an http URL with `data:` in its query.
- 0060df2: `resolveCredentialOffer` keeps the offer, which can carry the pre-authorized code, out of its error messages. Transaction data that is not base64url encoded UTF-8 or does not validate gives `invalid_transaction_data`.
- Updated dependencies [90614a9]
- Updated dependencies [c3e5919]
- Updated dependencies [0060df2]
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [f6d2c57]
- Updated dependencies [5d665bb]
- Updated dependencies [946d9af]
- Updated dependencies [0060df2]
- Updated dependencies [0060df2]
- Updated dependencies [a2e8676]
- Updated dependencies [25c7506]
- Updated dependencies [0060df2]
- Updated dependencies [0060df2]
- Updated dependencies [0f663bf]
- Updated dependencies [0060df2]
- Updated dependencies [755e2eb]
- Updated dependencies [0060df2]
- Updated dependencies [ec2ed51]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @openid4vc/utils@0.10.0
  - @openid4vc/oauth2@0.10.0
  - @owf/identity-common@0.8.0
  - @owf/jose@0.8.0

## 0.9.2

### Patch Changes

- 9886bc1: Pass the `credential_response_encryption` JWK to the `decryptJwe` callback when decrypting credential and deferred credential responses, matching how the issuer binds the key when decrypting credential requests.
- 086982b: Send the `credential_response_encryption` `alg` where the issuer's version expects it: inside the `jwk` for OpenID4VCI 1.0, and next to the `jwk` for draft 14/15. The client now fails before sending the request if neither the `jwk` nor the request has an `alg`.
- Updated dependencies [410d45a]
- Updated dependencies [23f227b]
  - @openid4vc/oauth2@0.9.2
  - @owf/identity-common@0.7.0
  - @openid4vc/utils@0.9.2

## 0.9.1

### Patch Changes

- 33576aa: Preserve authorization-server DPoP nonces across authorization challenge, presentation-during-issuance, and PAR flows.
- b74d901: Add `Openid4vciIssuer.parseNotificationRequest` to validate a Notification Request at the issuer's notification endpoint. An invalid request throws an `Oauth2ServerErrorResponseError` with the new `Oauth2ErrorCodes.InvalidNotificationRequest`. `Oauth2ErrorCodes.InvalidNotificationId` is added for unknown notification ids.
- Updated dependencies [33576aa]
- Updated dependencies [b74d901]
  - @openid4vc/oauth2@0.9.1
  - @owf/identity-common@0.6.2
  - @openid4vc/utils@0.9.1

## 0.9.0

### Minor Changes

- d8538f7: Support Credential Request encryption for regular and deferred issuance:
  
  - Reject plaintext requests before payload validation when issuer metadata requires request encryption.
  - Validate issuer `credential_request_encryption` metadata and encrypt client requests when required or when callers provide `credentialRequestEncryption`, with optional `kid` and `enc` selectors.
  - **Breaking:** Both `Openid4vciIssuer.parseCredentialRequest` and `Openid4vciIssuer.parseDeferredCredentialRequest` now return Promises and must be awaited. Their options require `contentType` alongside `issuerMetadata`, retaining the original `credentialRequest` and `deferredCredentialRequest` property names, respectively. Callers must deserialize plaintext `application/json` bodies into objects before calling these methods. For `application/jwt`, pass the raw compact JWE string; the library decrypts it using the issuer's `decryptJwe` callback and JSON-parses the payload. Both paths validate the resulting request object.
  - Do not send plaintext requests containing `credential_response_encryption` to OpenID4VCI V1 issuers, per §8.2. Encrypt these requests, or fail locally if the issuer does not advertise request encryption. Also require encrypted requests when issuer metadata mandates encryption or when response-encryption parameters are included for an issuer advertising request encryption. Preserve plaintext requests with encrypted responses for earlier drafts when request encryption is not advertised.
  - Align `verifyCredentialRequestEncryption` with the existing response verifier's positional arguments.
  - Reject unsupported compression (`zip`) in credential requests and response-encryption parameters.
  - Document that decryption callbacks return `{ decrypted: false }` for invalid ciphertext and throw only for internal failures, which are reported as server errors.
  - Report a server error when a plaintext request requests response encryption from a V1 issuer advertising response encryption without request-encryption support.

### Patch Changes

- 34bd5c9: Add a `signedMetadata` option to `Openid4vciClient.resolveIssuerMetadata` to choose whether the credential issuer metadata must be signed: `required`, `preferred` or `disallowed`. The default is `preferred` with a `verifyJwt` callback, and `disallowed` without one. Accepting signed metadata requires the `verifyJwt` callback, which is now part of the `Openid4vciClient` callbacks type.
  
  The option is now sent as the `Accept` header. With `preferred` this is `application/jwt, application/json;q=0.9`, so issuers that only return signed metadata when the client asks for a JWT now return it.
- Updated dependencies [bf9b7c8]
- Updated dependencies [fa1ce42]
- Updated dependencies [34bd5c9]
  - @owf/identity-common@0.6.1
  - @openid4vc/utils@0.9.0
  - @openid4vc/oauth2@0.9.0

## 0.8.2

### Patch Changes

- @openid4vc/oauth2@0.8.2
  - @openid4vc/utils@0.8.2

## 0.8.1

### Patch Changes

- 4ae057c: Accept the JWT `typ` header in its full media type form (`application/openid4vci-proof+jwt`) and in any casing, as RFC 7515 Section 4.1.9 requires. This applies to client attestations, client attestation PoPs, JAR request objects, access tokens, credential request proofs, key attestations and signed credential issuer metadata. Created JWTs still use the short lowercase form. `@openid4vc/utils` adds `isJwtTyp(value, typ)` for the check, and `zTyp(typ)`, a schema that uses it. It keeps `typ` as sent, so the `typ` of the parsed header types is now `string`.
- Updated dependencies [4ae057c]
  - @openid4vc/utils@0.8.1
  - @openid4vc/oauth2@0.8.1

## 0.8.0

### Patch Changes

- 3f5adbd: Add optional `issuer_info` Credential Issuer Metadata support following ETSI TS 119 472-3, with independent `IssuerInfo`, `IssuerInfoEntry`, and `zIssuerInfo` exports.
- Updated dependencies [2538f35]
- Updated dependencies [3b10167]
- Updated dependencies [03a2040]
  - @openid4vc/oauth2@0.8.0
  - @openid4vc/utils@0.8.0

## 0.7.0

### Minor Changes

- 736fc56: BREAKING: `parseCredentialRequest` now checks the `credential_response_encryption` of the request against the `credential_response_encryption` of the issuer metadata, and rejects it with `invalid_encryption_parameters` when encryption is required but missing, when the issuer does not advertise encryption, or when the `alg`, `enc` or `zip` value is not supported. Issuers that encrypt credential responses must advertise `credential_response_encryption` in their metadata. `parseDeferredCredentialRequest` (and `Openid4vciIssuer.parseDeferredCredentialRequest`) now requires `issuerMetadata` and performs the same check. The check is also exported as `verifyCredentialResponseEncryption`, and the issuer metadata schema accepts `zip_values_supported`.

### Patch Changes

- c6a2562: Verify that a key attestation meets the `key_attestations_required` (`key_storage` and `user_authentication`) from the credential issuer metadata. Pass `keyAttestationsRequired` to the jwt and attestation proof verification (also on `Openid4vciIssuer`), or call `verifyKeyAttestationRequirements` directly.
- Updated dependencies [1beaa04]
- Updated dependencies [5d2179b]
- Updated dependencies [222ed67]
- Updated dependencies [c0107e4]
  - @openid4vc/oauth2@0.7.0
  - @openid4vc/utils@0.7.0

## 0.6.0

### Patch Changes

- 2a28c82: Reject a pushed authorization request or interactive authorization request containing a `request_uri` parameter with an `invalid_request` error, instead of fetching the `request_uri`.
- 28fb188: Return the `unknown_credential_configuration` error (OpenID4VCI 1.0 §8.3.1) when a credential request references a `credential_configuration_id` that is not in the issuer's `credential_configurations_supported`. Previously `parseCredentialRequest` threw a generic `Oauth2Error` and `Openid4vciIssuer.parseCredentialRequest` reported it as `invalid_credential_request`.
- Updated dependencies [0d30e2d]
- Updated dependencies [f3efa25]
- Updated dependencies [83123e8]
- Updated dependencies [2a28c82]
- Updated dependencies [83123e8]
- Updated dependencies [18f267c]
- Updated dependencies [019f316]
  - @openid4vc/oauth2@0.6.0
  - @openid4vc/utils@0.6.0

## 0.5.6

### Patch Changes

- edfc2b5: Move the `@openid4vc/*` packages from the `oid4vc-ts` repository into `identity-common-ts`. The `@openid4vc/*` packages keep being versioned together, separately from the other packages in this repository.
  
  The packages stay ESM-only. Type declarations are now exposed through the `types` export condition, and `main` points to the ESM build. `require('@openid4vc/oauth2')` loads the ESM build, which needs a Node.js version that supports `require(esm)` (Node.js 20.19 and later, or 22.12 and later).
  
  The builds no longer include copies of code from other `@openid4vc/*` packages. `@openid4vc/oauth2` bundled its own copy of `ValidationError`, so `instanceof ValidationError` checks against the class exported by `@openid4vc/utils` failed for some errors thrown by `@openid4vc/oauth2`. `@openid4vc/openid4vci` and `@openid4vc/openid4vp` bundled copies of `zOauth2ErrorResponse` and `addSecondsToDate`. `@openid4vc/oauth2` now exports the `VerifyClientAttestationOptions` type.
- Updated dependencies [410dae1]
- Updated dependencies [edfc2b5]
  - @openid4vc/oauth2@0.5.6
  - @openid4vc/utils@0.5.6

## 0.5.5

### Patch Changes

- 6060c2d: Add `getAuthorizationServerMetadata` and `getJwks` callbacks to the `CallbackContext`, allowing authorization server metadata and JWK Sets to be resolved without performing a request.
  
  This makes it possible to avoid network requests for metadata and keys that the caller already has (for example an authorization server hosted by the same application, which would otherwise result in an HTTP request to itself when verifying an access token it issued), and to serve metadata and keys from a cache.
  
  Both callbacks are optional. If not provided, or if they return `undefined`, the metadata and JWK Sets are fetched over HTTP as before. `getAuthorizationServerMetadata` can additionally return `null` to indicate the metadata definitively does not exist, so it is not requested again.
  
  Values returned by the callbacks are validated exactly like fetched values: a JWK Set is parsed with the JWK Set schema, and authorization server metadata is parsed with the authorization server metadata schema and must have an `issuer` matching the requested issuer.
  
  The second parameter of the exported `fetchJwks` and `fetchAuthorizationServerMetadata` functions now also accepts an object with `fetch` and the matching resolve callback, in addition to the `Fetch` implementation it accepted before.
- Updated dependencies [6060c2d]
  - @openid4vc/oauth2@0.5.5
  - @openid4vc/utils@0.5.5

## 0.5.4

### Patch Changes

- Updated dependencies [63aeaa9]
  - @openid4vc/oauth2@0.5.4
  - @openid4vc/utils@0.5.4

## 0.5.3

### Patch Changes

- 9c4c66c: Add support for di_vp proofs in credential requests
- Updated dependencies [9c4c66c]
- Updated dependencies [6886ca5]
  - @openid4vc/oauth2@0.5.3
  - @openid4vc/utils@0.5.3

## 0.5.2

### Patch Changes

- 78cdbca: Bring key attestations in line with the OpenID4VCI 1.0/1.1 key attestation format.

  - Emit `key-attestation+jwt` as the `typ` when creating a key attestation (previously the pre-final `keyattestation+jwt`). Verification still accepts the legacy value.
  - Fix an inverted validation that rejected a JWT header carrying both `trust_chain` and `kid`; the spec requires `kid` to be present when `trust_chain` is used for signature verification (fixed for both the key attestation and the `jwt` proof type headers).
  - Require `attested_keys` (and, when present, `key_storage`/`user_authentication`) to be non-empty arrays.
  - Make the `nonce` claim optional at the schema level; it is only required when the Credential Issuer has a Nonce Endpoint, which is enforced via `expectedNonce` during verification.

- fe01c0d: Fix credential response check to match spec definition
- Updated dependencies [33adaf0]
  - @openid4vc/oauth2@0.5.2
  - @openid4vc/utils@0.5.2

## 0.5.1

### Patch Changes

- 375b422: fix: legacy fallback to extracting authorization server metadata from issuer metadata. This broke with making grant_types_suppoted required. To not introduce a breaking change, we now assume the issuer only supports pre-auth flow if the authorization server metadata is in the issuer metadata. This legacy behavior will be removed once support for pre v1.0 oid4vci draft versions will be removed
  - @openid4vc/oauth2@0.5.1
  - @openid4vc/utils@0.5.1

## 0.5.0

### Minor Changes

- fa29ab6: chore: drop node 18 support. Lowest supported Node.JS version is now 20.19 +
- 6d35a38: refactor: To support credential response encryption, the `createCredentialResponse` now returns an object containing the `credentialResponse` parameter and optionally a `credentialResponseJwt`.
- 1a8372b: Parses and Verify grant types against grant_types_supported.
  This can cause issues if the authorization server does not have the
  correct grant_types_supported configured correctly.

### Patch Changes

- 4877518: fix: make an exception for openid4vci-proof+jwt jwt typ where iss value does not match the did in the jwt proof header
- 6d35a38: feat: add support for request & reponse encryption
- fa29ab6: feat: add support for Node 26
- ba93c72: feat: add support for the new Interactive Authorization Endpoint from OpenID4VCI 1.1 draft to allow presentation during issuance. NOTE: this feature is experimental and not stable in OpenID4VCI yet, it may be changed in this library in an incompatible way in a patch release.
- 3fb55be: Remove exp field from wallet attestation JWT payload schema
  Export CreateCredentialResponseOptions type
- 943be7d: fix: source credential response encryption `alg` from the JWK

  `credential_response_encryption` no longer requires a top-level `alg` (per OpenID4VCI V1 the key management algorithm is carried in `jwk.alg`), so parsing no longer fails when it is absent. The optional `zip` parameter was added. The response encryptor now sources `alg` from `jwk.alg`, falling back to a top-level `alg` for backwards compatibility with draft 14/15 wallets (where it was a required member).

- Updated dependencies [4877518]
- Updated dependencies [6d35a38]
- Updated dependencies [fa29ab6]
- Updated dependencies [ba93c72]
- Updated dependencies [675b5b2]
- Updated dependencies [fa29ab6]
- Updated dependencies [3fb55be]
- Updated dependencies [1a8372b]
  - @openid4vc/oauth2@0.5.0
  - @openid4vc/utils@0.5.0

## 0.4.5

### Patch Changes

- 9c0ac58: fix: allow non-integer (decimal) numbers for JWT claims (iat/nbf/exp)
- Updated dependencies [9c0ac58]
- Updated dependencies [4fb7574]
  - @openid4vc/oauth2@0.4.5
  - @openid4vc/utils@0.4.5

## 0.4.4

### Patch Changes

- 0bf46b7: feat: add support for RFC 9207 OAuth 2.0 Authorization Server Issuer Identification and add methods to the Oauth2Client and Openid4vciClient to parse and verify an authorization response. To meet HAIP requirements you should set `authorization_response_iss_parameter_supported` to true in your authorization server, and in the wallet you should use the new `Openid4vciClient.parseAndVerifyAuthorizationResponseRedirectUrl` to parse and verify the authorization response. The verification method only verifies against the authorization server metadata, while HAIP/FAPI require the value to ALWAYS be present. In the future a method will be added that verifies if the authorization server metadata is aligned with the requirements of HAIP. This way the verification methods can stay simpler, and verify based on the authorization server metadata.
- 3f3cfe7: fix: throw error in well known metadata retrieval if an error was thrown during first try
- 3f3cfe7: chore: better zod errors with more detail of nested errors
- Updated dependencies [0bf46b7]
- Updated dependencies [3f3cfe7]
- Updated dependencies [3f3cfe7]
  - @openid4vc/oauth2@0.4.4
  - @openid4vc/utils@0.4.4

## 0.4.3

### Patch Changes

- 9ca7372: fix(openid4vci): allow number/null for nested mdoc path values. This allows to access nested claims in arrays, after the namespace and element
- 5f901f0: fix: correctly transform the format identifiers vc+sd-jwt and dc+sd-jwt between different openid4vci (draft) versions
- 6bbe2ee: fix: allow both credential and credentials to be present in credential response. This enables integration with issuers that return both for backwards compatibility
- 5f901f0: chore: rename `OpenId4VciDraftVersion` to `OpenId4VciVersion`. `OpenId4VciDraftVersion` is deprecated, but has been kept for backwards compatibility
- 5f901f0: fix(openid4vci): transform claims between object and array between drafts
- 5f901f0: fix: transformation of credential issuer metadata to draft 11. An issue with the validation logic resulted in the v1 to draft 11 transformation logic to throw a validation error
  - @openid4vc/oauth2@0.4.3
  - @openid4vc/utils@0.4.3

## 0.4.2

### Patch Changes

- 05af867: fix: add fallback handling when fetch request fails for metadata requests which have multiple URLs to be tried. It's impossible to e.g. detect a CORS exception,
  so instead we try the other URLs in case of a fetch error, and only throw the error if all requests failed.

  This is supported for both fetching credential issuer metadata and authorization server metadata.

- Updated dependencies [05af867]
  - @openid4vc/utils@0.4.2
  - @openid4vc/oauth2@0.4.2

## 0.4.1

### Patch Changes

- 2ead756: fix(openid4vci): loosen type validation for `format` in credential request. Previously an error would be thrown if both `format` and `credential_configuration_id` were present. Some wallets use this to broaden compatibilty, so it makes sense to not throw on this
  - @openid4vc/oauth2@0.4.1
  - @openid4vc/utils@0.4.1

## 0.4.0

### Minor Changes

- dfa7819: Remove support for the CommonJS/CJS syntax. Since React Native bundles your code, the update to ESM should not cause issues. In addition all latest minor releases of Node 20+ support requiring ESM modules. This means that even if you project is still a CommonJS project, it can now depend on ESM modules. For this reason oid4vc-ts is now fully an ESM module.

### Patch Changes

- Updated dependencies [dfa7819]
  - @openid4vc/oauth2@0.4.0
  - @openid4vc/utils@0.4.0

## 0.3.0

### Minor Changes

- 70b9740: Add support for OpenID4VCI draft 15. It also includes improved support for client (wallet) attestations, and better support for server side verification.

  Due to the changes between Draft 14 and Draft 15 and it's up to the caller of this library to handle the difference between the versions. Draft 11 is still supported based on Draft 14 syntax (and thus will be automatically converted).

- 6e9c839: feat: stricter type validation for credential_signing_alg_values_supported. Especially for `mso_mdoc` this will have impact as it will disallow the use of string identifiers, since the spec requires it to be COSE Algorithms (numbers)
- fccae5c: chore: update to zod 4. Although the public API has not changed, it does impact the error messages and some of the error structures
- 5d46285: Add support for W3C VCDM 2.0 SD-JWT format.
- 06db16a: feat: add support for JAR in pushed authorization requests.

  NOTE: the `parsePushedAuthorizationRequest` now optionally returns an `authorizationRequestJwt` parameter. You MUST pass this to the `verifyPushedAuthorizationResponse` method to ensure the JWT is verified.

- 5d46285: All types related to the legacy `vc+sd-jwt` format (now `dc+sd-jwt`) have been renamed and marked as deprecated:

  - `SdJwtVcFormatIdentifier` is now `LegacySdJwtVcFormatIdentifier`
  - `zSdJwtVcCredentialIssuerMetadataDraft14` is now `zLegacySdJwtVcCredentialIssuerMetadataDraft14`
  - `zSdJwtVcCredentialRequestFormatDraft14` is now `zLegacySdJwtVcCredentialRequestFormatDraft14`
  - `zSdJwtVcFormatIdentifier` is now `zLegacySdJwtVcFormatIdentifier`

  Please update your implementations to use the new `dc+sd-jwt` format.

- e206509: Add support for deferred credential issuance and Draft 16 of the OpenID for Verifiable Credential Issuance.
- 8c5a70e: feat: update draft 16 to v1.0. This only introduces one breaking change requiring a transaction_id in the deferred credential response. For this reason we replaced the Draft16 support with V1. All other drafts are still supported.
- 70b9740: fix typo in param from authorizationServerMetata to authorizationServerMetadata
- 78c1841: fix: loosen type validation to not error on issuer metadata that aligns with multiple draft versions
- 1b5e003: renamed oid4vci to openid4vci. This includes the package name, but also the class names and oid4vpRequestUrl to openid4vpRequestUrl
- 70b9740: replace the `dpopJwk` return value with `dpop` object with `jwk` key. It now also returns the `jwkThumbprint`
- 53c44bb: Fixes the credential issuer metadata, which is now correctly transformed to the syntax of Draft 16. In addition, some typing issues have also been fixed which prevented to get the types of nested fields.

  In addition, credential type-specific issuer metadata Zod types (e.g., `zMsoMdocCredentialIssuerMetadata`) now also match against the common credential configuration parameters.

- 26451d7: Before this PR, all packages used Valibot for data validation.
  We have now fully transitioned to Zod. This introduces obvious breaking changes for some packages that re-exported Valibot types or schemas for example.
- f798259: refactor: change the jwt signer method 'trustChain' to 'federation' and make 'trustChain' variable optional.
- 5bc407d: feat: do not break on invalid credential configurations that are not used for the current exchange. A new `knownCredentialConfigurationsSupported` is added to the issuer metadata result, which contain the valid credential configurations for known formats.

  Only a shallow validation is done when receiving the metadata, allowing metadata with some invalid configurations for format-specific properties to stil be used for issuing and requesting other credential configurations.

- eaad24f: feat(openid4vci): supported for creating, resolving and verifiying signed credential issuer metadata
- c23c86f: add support for sha-384, sha-512, rename SHA-256 to sha-256 to align with IANA hash algorithm names (<https://www.iana.org/assignments/named-information/named-information.xhtml>)

### Patch Changes

- 27a508c: feat(openid4vc): support the new issuer metadata url
- 5b69ca4: Fixes miscellaneous typos and adds code to the authorization request.
- e206509: Fix a myriad of typos across errors, comments, and variable names.
- c29dd5a: fix: entry file in package.json for cjs to point to the correct file extension
- ec552d7: support key-attestation+jwt in addition to keyattestation+jwt when verifying key attestation
- c8ce780: fix: path where oauth2 authorization server metadata is retrieved from.

  For OAuth you need to put `.well-known/oauth-authorization-server` between the origin and path (so `https://funke.animo.id/provider` becomes `https://funke.animo.id/.well-known/oauth-authorization-server/provider`). We were putting the well known path after the full issuer url.

  It will now first check the correct path, and fall back to the invalid path.

- 404e1fe: Fixed the definition of the claims field in the issuer metadata for multiple draft versions.
- 158fa8c: feat: support node 22 and 24
- a28ceaa: The field `credentials` on the types `CredentialResponse` and `DeferredCredentialResponse` has been updated to correctly reflect the object structure present from Draft 15 and onwards of the OpenID for Verifiable Credential Issuance specification.
- 3b9b88a: fix: create fetch wrapper that always calls toString on URLSearchParams as React Native does not encode this correctly while Node.JS does
- 1ba4a59: Add support for parsing and verifying array 'aud' in JWTs.
- Updated dependencies [70b9740]
- Updated dependencies [fccae5c]
- Updated dependencies [06c016f]
- Updated dependencies [06db16a]
- Updated dependencies [08dbc00]
- Updated dependencies [a70c87b]
- Updated dependencies [5b69ca4]
- Updated dependencies [e206509]
- Updated dependencies [2cc4e31]
- Updated dependencies [e206509]
- Updated dependencies [70b9740]
- Updated dependencies [c29dd5a]
- Updated dependencies [70b9740]
- Updated dependencies [c8ce780]
- Updated dependencies [26451d7]
- Updated dependencies [e9483ca]
- Updated dependencies [c2c3499]
- Updated dependencies [f798259]
- Updated dependencies [9bf578f]
- Updated dependencies [158fa8c]
- Updated dependencies [d9b8118]
- Updated dependencies [c23c86f]
- Updated dependencies [4d1bfd7]
- Updated dependencies [3b9b88a]
- Updated dependencies [ef05cf9]
- Updated dependencies [1ba4a59]
- Updated dependencies [80d0ec1]
- Updated dependencies [1ad09cf]
  - @openid4vc/oauth2@0.3.0
  - @openid4vc/utils@0.3.0

## 0.2.0

### Minor Changes

- 0f60387: feat: add key attestations

### Patch Changes

- Updated dependencies [0f60387]
- Updated dependencies [3f6d360]
  - @openid4vc/oauth2@0.2.0
  - @openid4vc/utils@0.2.0

## 0.1.4

### Patch Changes

- Updated dependencies [12a517a]
  - @openid4vc/oauth2@0.1.4
  - @openid4vc/utils@0.1.4

## 0.1.3

### Patch Changes

- d4b9279: chore: create github release
- Updated dependencies [d4b9279]
  - @openid4vc/oauth2@0.1.3
  - @openid4vc/utils@0.1.3

## 0.1.2

### Patch Changes

- 1de27e5: chore: correct formatting for publishing
- Updated dependencies [1de27e5]
  - @openid4vc/oauth2@0.1.2
  - @openid4vc/utils@0.1.2

## 0.1.1

### Patch Changes

- 6434781: docs: add readme
- Updated dependencies [6434781]
  - @openid4vc/oauth2@0.1.1
  - @openid4vc/utils@0.1.1

## 0.1.0

### Minor Changes

- 71326c8: feat: initial release

### Patch Changes

- 3bcbd08: export additional types
- Updated dependencies [71326c8]
  - @openid4vc/oauth2@0.1.0
  - @openid4vc/utils@0.1.0
