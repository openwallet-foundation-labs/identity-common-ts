---
'@owf/identity-common': minor
'dcql': major
---

New: the validation code `unsupported`, for a value or feature the library does not implement, with the `supported` values as context. `DcqlQuery.parse` reports a credential query `format` it does not implement as `unsupported` instead of `invalid_value`.
