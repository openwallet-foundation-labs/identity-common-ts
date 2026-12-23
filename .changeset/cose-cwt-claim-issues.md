---
'@owf/cose': minor
---

BREAKING: `CwtPayload.verifyClaims`, and so `Cwt.verify`, throws a `CoseError` with an issue per claim that doesn't verify, like `verifyJwtClaims` of `@owf/jose`. The codes are `claim_missing`, `claim_value_mismatch`, `expired` and `not_yet_valid`, and `path` is the claim key. `CwtClaimVerificationError` is removed.
