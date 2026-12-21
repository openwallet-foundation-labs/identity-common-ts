---
"@owf/x509": patch
---

`parseCertificate` no longer fails on a certificate whose non-critical `qcStatements` extension contains a QC statement that doesn't match its ETSI EN 319 412-5 schema, such as a QcPDS statement with a `UTF8String` language. The statement is skipped and its id is listed in the new `qcStatements.invalidStatementIds`. A malformed statement in a critical `qcStatements` extension still throws.
