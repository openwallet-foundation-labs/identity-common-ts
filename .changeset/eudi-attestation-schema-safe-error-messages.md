---
'@owf/eudi-attestation-schema': patch
---

The errors of `verifySchemaMeta`, `resolveSchemaReferences`, `assertValidSchemaMeta` and the `build()` of the builders list the errors of the document with `validationErrorMessage` of `@owf/identity-common`, so they escape control characters and list at most five errors at each level, each with its code. The `typ` of a SchemaMeta JWS, the `vct`, `extends` and `integrity` of a fetched document, and the `vct` of a catalogue entry are escaped and cut off with `errorMessageValue`. These values come from the JWS or the fetched documents, so they can no longer start a line of their own in a log, and the message no longer grows with the number of errors.
