---
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** a Status List Token that doesn't verify is rejected with the `StatusListError` of `@owf/token-status-list` itself, so it keeps its issues, e.g. `expired` for an expired Status List Token, instead of a `StatusListError` with `details` `{ uri }` and, for a failed time check, a `JwtTimeClaimError` with `JWT_EXPIRED` as `cause`. `StatusListVerificationErrorDetails` is removed, as no error has these `details` anymore.
