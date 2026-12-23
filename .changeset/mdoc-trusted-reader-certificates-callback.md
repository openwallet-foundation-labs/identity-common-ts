---
'@owf/mdoc': patch
---

`Holder.verifyDeviceRequest` and `ReaderAuth.verify` take a `GetTrustedReaderCertificatesCallback` as `trustedCertificates`, and `IsoMdocDcApi.parseRequest` as `trustedReaderCertificates`. It returns the trust anchors for one doc request from its items request and the certificate chain of its reader auth, for when trust depends on what the reader requests, e.g. the CAs of a RICAL (ISO/IEC 18013-5 second edition Annex F) for the requested docType. When the signature or x5t check of a reader auth fails, its chain check fails without calling it, and it is not called when certificate chain validation is disabled. Returning no certificates fails the chain check, and an error it throws rejects the verification instead of failing a check.
