---
'@owf/x509': patch
---

Add `verifyCertificateChain`, which validates a certificate chain up to a trusted certificate (RFC 5280 clause 6.1) and returns the validated path. It checks the issuer, signature and validity period of the certificates, the basic constraints, path length and key usage of the issuers, and rejects critical extensions that are not supported. It can be used for the `x509.verifyCertificateChain` callback of the `MdocContext` of `@owf/mdoc`.
