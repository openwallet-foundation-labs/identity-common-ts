---
'@owf/eudi-access-certificate': minor
---

An access certificate of a natural person is invalid without a semantic identifier `serialNumber` (ETSI TS 119 475 GEN-5.1.5-01). `missing_serial_number` and `invalid_serial_number` are errors instead of warnings.

**Breaking:** `getAccessCertificateSubjectIdentifier` throws where it returned `undefined`, and creating a certificate for a natural person requires such a `serialNumber`.
