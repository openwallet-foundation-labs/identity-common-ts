---
'@owf/eudi-access-certificate': minor
---

**Breaking:** every failure of `@owf/eudi-access-certificate` is an `AccessCertificateError`, typed by its issues, and the code of an issue says what failed.

- `AccessCertificateValidationError` is removed. An access certificate or options that do not validate throw an `AccessCertificateError` with the same `issues`. It is no longer a `ValidationError` of `@owf/identity-common`.
- A failure of `@owf/x509` is an `AccessCertificateError` with the issues of the `X509Error` and that error as `cause`, instead of the `X509Error` itself. For example, `parseAccessCertificate` rejects input that is not a certificate with `invalid_format`, and `createAccessCertificate` rejects a private key with `invalid_argument`.
