---
'@owf/mdoc': patch
---

Support `readerAuthAll` of ISO/IEC 18013-5 second edition (10.2.2, 12.5): signatures over every items request and the `deviceRequestInfo` of a device request.

- `IsoMdocDcApi.createRequest` signs it with the new `readerAuthAll` option, next to or instead of `readerAuth`.
- `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` verify it, where they ignored it before. Every signature of a request has to be valid, and a doc request is trusted when the reader of one of the signatures that cover it is. `trustedReaderAuthAllCertificateChain` of a doc request is only set when a reader trusted for it signed the whole request, including its use cases.
- A `GetTrustedReaderCertificatesCallback` is called for each doc request with the certificate chain of each `ReaderAuthAll`, and then of its own `ReaderAuth`, until one is trusted.
- `DeviceRequest` has `readerAuthAll`, and its `version` defaults to `'1.1'` with it. `ReaderAuthAll` and `ReaderAuthenticationAll` are the new structures.
- `DeviceEngagement` has `capabilities`, whose `readerAuthAllSupport` tells a reader whether the mdoc supports `readerAuthAll` (10.2.6).
