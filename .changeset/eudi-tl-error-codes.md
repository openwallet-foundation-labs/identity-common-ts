---
'@owf/eudi-tl': minor
---

**Breaking:** `TrustedListValidationError`, `TrustedListParseError` and `TrustedListSignatureError` are removed. Every error of `@owf/eudi-tl` is a `TrustedListError`, and the code of its issue says what failed.

| Removed | Catch a `TrustedListError` with |
| --- | --- |
| `TrustedListValidationError` | the same issues, e.g. `missing_value` for a required element. It is no longer a `ValidationError` of `@owf/identity-common` |
| `TrustedListParseError` | `invalid_format` with the `format` `xml` |
| `TrustedListSignatureError` | `missing_value` without a `ds:Signature`, `invalid_format` for more than one or one that is not a child of the root, `invalid_signature` for a signature that does not verify, `key_not_found` without a signer certificate, `untrusted_signer` for a signer that is not among the `trustAnchors`, and `invalid_argument` without `trustAnchors` |

`parseTrustedList`, `verifyTrustedListSignature` and `loadTrustedList` throw a `TrustedListError` with `invalid_format` for XML that is not well-formed, instead of the `ParseError` of `@xmldom/xmldom`.
