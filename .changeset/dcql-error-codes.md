---
'dcql': major
---

A `DcqlError` can also have the common codes of `@owf/identity-common`: claim values that `deepMerge` can't merge are `invalid_argument`.

**Breaking:** `DcqlValidationError` is removed. Every error of `dcql` is a `DcqlError`, which takes `(message, { issues, cause })` and has the `issues` of input that does not validate. `DcqlQuery.parse`, `DcqlPresentation.parse` and `DcqlPresentationResult.fromDcqlPresentation` and `validate` throw a `DcqlError` where they threw a `DcqlValidationError`. Catch `DcqlError` and read the codes of its issues.
