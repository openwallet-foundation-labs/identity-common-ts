---
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** The signer of the Status List Token of a credential is established from its header before `verifyStatusJws` is called, so a header that identifies the signer in more than one way, or a DID `kid` that is not the `iss`, is rejected. The new `statusListJwtVerification` option, of the instance or of `verify` and `safeVerify`, narrows the accepted signers and algorithms, for example `{ allowedSignerMethods: ['x5c'] }` to reject a token signed with a key in its own `jwk` header.
