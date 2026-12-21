---
'@owf/eudi-attestation-schema': patch
---

`resolveSchemaReferences` verifies the `integrity` of a document over the bytes the `resolve` callback returned. For a `Uint8Array` that is a view into a larger buffer, such as a subarray or a Node.js `Buffer` of a short response, it hashed the whole underlying buffer, so a document with a correct `integrity` failed with `integrity mismatch`, and the hashed bytes were not the bytes that were parsed.
