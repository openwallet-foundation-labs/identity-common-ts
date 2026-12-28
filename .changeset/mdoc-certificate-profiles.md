---
"@owf/mdoc": patch
"@owf/x509": patch
---

Add checks for certificate profiles.

- `validateCertificateProfile` of `@owf/x509` checks the content of a parsed certificate against a `CertificateProfile`, and returns all issues with the codes in `CERTIFICATE_PROFILE_VALIDATION_CODES`.
- `@owf/mdoc` exports the profiles of ISO/IEC 18013-5:2021 Annex B for it: `IACA_ROOT_CERTIFICATE_PROFILE` and `MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE`. Verifying an mdoc does not check them.
- `parseCertificate` of `@owf/x509` returns the `issuerAlternativeNames` of a certificate, and throws an `X509Error` for an issuer alternative name extension that can't be decoded.
