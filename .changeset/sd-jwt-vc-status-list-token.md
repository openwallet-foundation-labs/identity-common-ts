---
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** The signer of the Status List Token of a credential is established from its header before `status.verifyJws` is called, so a header that identifies the signer in more than one way, or a DID `kid` that is not the `iss`, is rejected. The new `signer`, `allowedSignerMethods`, `allowMultipleSignerMethods` and `allowedAlgorithms` of the `status` options, of the instance or of `verify` and `safeVerify`, narrow the accepted signers and algorithms, for example `{ allowedSignerMethods: ['x5c'] }` to reject a token signed with a key in its own `jwk` header. To verify every token with a key of your own, as `statusVerifier` did, pass `signer: { method: 'custom', alg, kid }`, which ignores the header. `allowedSignerMethods: ['custom']` still rejects a header with an `x5c`, `jwk`, `trust_chain` or DID `kid`.
