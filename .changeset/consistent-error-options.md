---
'@owf/identity-common': minor
'@owf/crypto': minor
'@owf/x509': minor
'@owf/token-status-list': minor
'@owf/openid-federation': minor
'@owf/eudi-access-certificate': minor
'@owf/eudi-attestation-schema': minor
'@owf/eudi-jades': minor
'@owf/eudi-lote': minor
'@owf/eudi-registration-certificate': minor
'@owf/eudi-tl': minor
'@owf/cose': minor
'@owf/jose': minor
'@owf/mdoc': patch
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.

`X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.

**Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.
