---
"@openid4vc/oauth2": minor
"@openid4vc/openid4vci": minor
---

Verify every client authentication method on the server, not only client attestations.

- `verifyClientAuthentication`, also on `Oauth2AuthorizationServer`, verifies `client_secret_basic`, `client_secret_post`, `none` (RFC 6749 Section 2.3), `attest_jwt_client_auth` and `attest_jwt_client_auth_dpop` (Attestation-Based Client Authentication draft 12), and requests without a client (`anonymous`). `parseClientAuthentication` gets it from a request.
- The verification of pushed authorization, authorization challenge, interactive authorization and access token requests uses it for the new `clientAuthentication` option.
- `attest_jwt_client_auth_dpop` is now supported for all of these, not only for access token requests.
- The `client_id` of an access token request must match the client attestation (draft 12 Section 7.5).

**Breaking:** `clientAuthentication` replaces `clientAttestation` in the result of parsing these requests, and in the options and the result of verifying them. A `clientAttestation` option is ignored, so migrate every call:

- Replace `clientAttestation: { ...parsed.clientAttestation, required: true }` with `clientAuthentication: { ...parsed.clientAuthentication, allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt] }`. The other options keep their names.
- `allowedMethods` is required and replaces `required` and the check of `token_endpoint_auth_methods_supported`. For an optional client attestation, add `SupportedClientAuthenticationMethod.None` and `'anonymous'`.
- Replace `result.clientAttestation.clientAttestation` with `result.clientAuthentication.clientAttestation`, and the same for `clientAttestationPop`.

Parsing now also rejects a request with more than one client authentication method, a malformed `Authorization: Basic` header, and a `client_secret` without `client_id`.
