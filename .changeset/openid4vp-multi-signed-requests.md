---
"@openid4vc/openid4vp": patch
---

Support multi-signed requests over the Digital Credentials API (`openid4vp-v1-multisigned`, OpenID4VP 1.0 Appendix A.3.2.2), which are signed for several client identifiers.

- `createOpenid4vpMultiSignedAuthorizationRequest`, also a method of `Openid4vpVerifier`, creates one. Each signature has its own `client_id` and `verifier_info` in its protected header.
- `resolveOpenid4vpAuthorizationRequest` accepts one, and uses the first signature that the `verifyJws` callback verifies. Signatures with a client identifier prefix that is not in `wallet.metadata.client_id_prefixes_supported` are skipped, if it is set.
- `parseOpenid4vpAuthorizationRequest` returns one with the new type `openid4vp_multi_signed`. Code that handles every `type` of the result has to handle this one too.
