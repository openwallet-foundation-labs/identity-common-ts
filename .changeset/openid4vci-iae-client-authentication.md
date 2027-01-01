---
"@openid4vc/openid4vci": minor
"@openid4vc/oauth2": patch
---

Authenticate the client in every request to the interactive authorization endpoint, including follow-up requests (OpenID4VCI 1.1 Section 6.1).

- `sendInteractiveAuthorizationRequest` calls the `clientAuthentication` callback. It retries once with the challenge of the server after a `use_attestation_challenge` error, accepts an `attestationChallenge` for the first request, and returns the most recent one. `Openid4vciClient.initiateAuthorization` returns it as `walletAttestation.attestationChallenge`, and `retrieveAuthorizationCodeUsingInteractiveAuthorization` accepts it as `attestationChallenge`.
- `parseInteractiveAuthorizationRequest` returns the `clientAuthentication` and `dpop` of a follow-up request, and rejects one with invalid client attestation or DPoP headers.
- `verifyInteractiveAuthorizationFollowUpRequest`, also on `Openid4vciIssuer`, verifies them against the client and the keys of the initial request.
- `@openid4vc/oauth2` exports `authorizationServerRequestWithRetry` and `VerifyAuthorizationRequestDpop`.

**Breaking:** the `callbacks` of the function `sendInteractiveAuthorizationRequest` require `clientAuthentication`. With `Openid4vciClient`, the callback it already has is now also used for these requests: it replaces client attestation headers passed in `additionalHeaders`, and `clientAuthenticationNone` sets the `client_id` of the request to its `clientId`.
