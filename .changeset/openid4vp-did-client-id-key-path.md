---
'@openid4vc/openid4vp': patch
---

A request with the `decentralized_identifier` (or `did`) client identifier prefix can be signed with a key named by a DID URL with a path or query, such as `did:example:123/keys/1`. The DID of the signing key was taken as everything before `#`, so such a request was rejected as not signed by the client identifier's DID. OpenID4VP 1.0 Section 5.9.3 only requires the `kid` to identify a key of the DID, and DID Core Section 3.2 lets a DID URL name it by a path, query or fragment.
