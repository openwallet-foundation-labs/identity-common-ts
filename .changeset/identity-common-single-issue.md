---
'@owf/identity-common': minor
---

An error with one issue takes the fields of that issue as its options, e.g. `new JoseError(message, { code: 'invalid_signature', cause })`. The `code` types the `context`. The issue gets the message of the error, an empty `path` and the severity `error`, unless given. New shared codes: `invalid_argument`, `invalid_signature`, `key_not_found` and `untrusted_signer`, and `unavailable` for a check that could not get what it needs other than by a fetch (`fetch_failed`), e.g. a callback that throws. Decoding base64, base64url, hex, UTF-8 or a JWT throws an `IdentityCommonError` with an `invalid_format` issue for the format, and a schema that can't be converted throws one with `invalid_argument`.

**Breaking:** `IdentityErrorOptions` is a union type. Combine it with `&` where an interface extended it.
