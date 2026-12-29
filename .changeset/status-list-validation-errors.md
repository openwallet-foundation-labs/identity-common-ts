---
'@owf/token-status-list': minor
'@owf/mdoc': patch
---

**Breaking:** `StatusListValidationError` is removed. Every failure of `@owf/token-status-list` is a `StatusListError`, in JWT and CWT format alike, and the code of its issue says what failed:

- A header, payload or claims that don't validate have their schema and claim codes, such as `claim_value_mismatch` for a `sub` that is not the `uri`. This includes `verifyStatusListJwtClaims`, which threw a `JoseError`, and `StatusListCwt.fromToken` and `verify`.
- A Status List Token that is not well-formed, a signature that doesn't verify and a header that identifies another signer have the code of the `JoseError` or `CoseError` they were thrown for, e.g. `invalid_signature`, with that error as `cause`.
- A status list that can't be decompressed, an `idx` outside the list and a status that is not Valid have the codes of `STATUS_LIST_VALIDATION_CODES`, and a fetch that fails has `fetch_failed`, as the `StatusListValidationError` had.

`@owf/mdoc` throws an `InvalidRevocationListError` for a status list in CWT format whose `lst` is not a compressed status list, or that fails verification for another reason than its signature, e.g. a key that does not fit its algorithm.
