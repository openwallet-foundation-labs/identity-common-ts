---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

The server-side verification asks the client for a new nonce or challenge, so clients can retry:

- A DPoP proof without the `expectedNonce` is rejected with `use_dpop_nonce` instead of `invalid_dpop_proof` (RFC 9449 Sections 8 and 9), also by `verifyResourceRequest`.
- A client attestation PoP without the `expectedChallenge` is rejected with `use_attestation_challenge` and status 400 instead of `invalid_client` and 401 (Attestation-Based Client Authentication draft 12 Section 6.1).

`Oauth2ServerErrorResponseError` and `Oauth2ResourceUnauthorizedError` have new `headers` with the `DPoP-Nonce` or `OAuth-Client-Attestation-Challenge` for the client. Add them to the error response, as clients can't retry without them.
