---
'@owf/mdoc': patch
---

`ReaderAuth.verify` returns the validated certificate chain of the reader as `trustedReaderCertificateChain`, like `trustedIssuanceChain` for issuers. `Holder.verifyDeviceRequest` returns it for each doc request in `docRequests`, and each doc request `IsoMdocDcApi.parseRequest` returns has it, so a wallet can answer only the doc requests of a trusted reader (ISO/IEC 18013-5 9.1.4 gives each doc request its own reader auth). It is undefined when certificate chain validation is disabled, or when a check of the reader auth failed, which only `safeVerify`, `safeVerifyDeviceRequest` and `safeParseRequest` return instead of throwing. A trusted chain is not returned for a reader auth whose signature or x5t check failed.
