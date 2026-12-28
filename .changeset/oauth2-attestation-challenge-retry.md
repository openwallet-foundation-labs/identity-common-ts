---
"@openid4vc/oauth2": patch
"@openid4vc/openid4vci": patch
---

`Oauth2Client.createAuthorizationRequestUrl` (when it uses PAR) and `Oauth2Client.sendAuthorizationChallengeRequest` now retry once with the challenge of the server after a `use_attestation_challenge` error, as the token request already did. They return the most recent challenge of the server as `attestationChallenge`, and so does `Oauth2Client.initiateAuthorization`. `Openid4vciClient.initiateAuthorization` returns it as `walletAttestation.attestationChallenge` for the `Oauth2Redirect` flow, unless the interactive authorization endpoint is used. The three `Oauth2Client` methods accept an `attestationChallenge` to use for the first request.

These two requests are retried once for each of the `use_dpop_nonce` and `use_attestation_challenge` errors, with the latest DPoP nonce and challenge of the server. As before, `use_dpop_nonce` is only retried when the `dpop` option is passed.

`clientAuthenticationClientAttestationJwtDpop` no longer drops the DPoP nonce when it replaces the DPoP proof of a request, so the retry after a `use_dpop_nonce` error works. When the request has a DPoP nonce, it is used instead of a client attestation challenge (Attestation-Based Client Authentication draft 12 Section 5.2).
