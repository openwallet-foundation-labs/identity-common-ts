---
'@owf/identity-common': minor
'@owf/jose': minor
---

The `expired` and `not_yet_valid` issues of `verifyJwtClaims` (and so of `verifyJwt`) carry what the time check compared, next to `expiredAt` or `validFrom`: the `now` and `skewSeconds` the claims were verified with, and the `maxAgeSeconds` for an `iat` older than the maximum age. A token a few seconds past the skew points to clock drift, one far past it to an expired or stale token. The contexts of these codes in `ValidationIssueContexts` have the new members as optional.
