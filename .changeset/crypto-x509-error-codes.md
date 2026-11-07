---
'@owf/crypto': minor
'@owf/x509': minor
---

Every error of `@owf/crypto` and `@owf/x509` has an issue with a specific code. `CryptoError` and `X509Error` are typed by these issues, and `CryptoValidationIssue` and `X509ValidationIssue` are exported.

`@owf/crypto`:

- A hash algorithm other than SHA-256, SHA-384 and SHA-512 is `unsupported`.
- A string without the PEM block that is asked for is `invalid_format` with the `format` `pem`.
- An AES key or block that `getAesBlockEncrypter` can't use is `invalid_argument`, with the `argument` `key` or `block`.

`@owf/x509`:

- Input that is not a certificate or CRL is `invalid_format` with the `format` `pem`, `base64`, `der`, `certificate` or `crl`, and the parse error as `cause`. An extension that does not decode is `invalid_format` at `['extensions', <name>]`, and a second instance of an extension is `not_allowed` at `['extensions', <oid>]`.
- A template value that `prepareCertificate`, `prepareCrl` or `assembleCertificate` can't use is `invalid_argument` with the `argument`, such as `serialNumber`, `notAfter`, `subject`, `extensions`, `crlNumber`, `nextUpdate` or `signature`. An issuer certificate or SPKI that does not parse is `invalid_format` at `['issuerCertificate']` or `['subjectPublicKey']`.
- A signature algorithm, key type or curve the package does not implement is `unsupported`.

**Breaking:** an `X509Error` for input that does not parse has the parse error as `cause`, no longer as `details`.
