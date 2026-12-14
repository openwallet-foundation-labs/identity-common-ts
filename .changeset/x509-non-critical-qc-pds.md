---
'@owf/x509': patch
---

`parseCertificate` no longer throws on a malformed QcPDS statement in a non-critical `qcStatements` extension, such as the UTF8String language (instead of the PrintableString of ETSI EN 319 412-5 Section 4.3.4) in the signer certificate of the German PID provider list. As RFC 5280 Section 4.2 allows, the statement is ignored: its id stays in `qcStatements.statementIds` and `qcStatements.pds` is empty. A malformed QcPDS in a critical extension, and any other malformed QC statement, still throws an `X509Error`.
