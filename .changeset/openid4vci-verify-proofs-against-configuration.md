---
"@openid4vc/openid4vci": minor
---

`Openid4vciIssuer.verifyCredentialRequestJwtProof` and `Openid4vciIssuer.verifyCredentialRequestAttestationProof` require a `credentialConfiguration` and verify the proof against it (OpenID4VCI 1.0 Section 12.2.4): the proof type must be in `proof_types_supported`, the proof `alg` in its `proof_signing_alg_values_supported` (Appendix F.1), and the proof key binding method in `cryptographic_binding_methods_supported` (a `jwk` key matches `jwk` or `cose_key`, a DID matches `did:<method>`). `key_attestations_required` of the proof type is used when `keyAttestationsRequired` is not passed. A proof key of another method (`x5c`, `federation`, `custom`) is rejected when binding methods are advertised. A check is skipped when its field is absent from the credential configuration. A failed check throws an `Oauth2ServerErrorResponseError` with `invalid_proof`, with the values from the proof escaped in its `error_description`.

**Breaking:** `credentialConfiguration` is required. Pass the credential configuration the request is for, for example `parseCredentialRequest(...).credentialConfiguration` or the configuration of the `credential_identifier`. Passing `{}` skips the checks.
