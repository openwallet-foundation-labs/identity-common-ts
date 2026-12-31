---
'@owf/token-status-list': minor
'@owf/mdoc': minor
'@sd-jwt/sd-jwt-vc': minor
---

Aligned with the published Token Status List specification, RFC 10100.

- `StatusListCwt` and `StatusListCwtProtectedHeaders` accept 279, the CoAP Content-Format ID registered for `application/statuslist+cwt`, as `typ` (sections 5.2 and 14.8). A token with it was rejected.
- `fetchStatusList` rejects a response without a 2xx status, such as a redirect that was not followed or a 304, with a `fetch_failed` issue (section 8.2).

**Breaking:** `zStatusListReference`, `zStatusClaim`, `zReferencedTokenJwtPayload` and `StatusListInfo` reject a `uri` that is not an absolute URI (sections 6.2 and 6.3), and so do `@owf/mdoc` and `@sd-jwt/sd-jwt-vc` for the status list of a credential. `StatusListCwtPayload` rejects a `timeToLive` that is not an integer (section 5.2). Round a fractional `timeToLive` and use an absolute URI, such as `https://example.com/statuslists/1`.
