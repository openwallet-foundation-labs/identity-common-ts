---
'@owf/eudi-registration-certificate': minor
---

The validate and parse functions, `decodeRegistrationCertificateJwt` and `decodeRegistrationCertificateCwt` accept `{ skipAccessCertificateBinding: true }` in place of `{ accessCertificateSub }`, to validate a registration certificate before its access certificate is known.

**Breaking:** functions that took `accessCertificateSub` as their last argument take `{ accessCertificateSub }` instead.
