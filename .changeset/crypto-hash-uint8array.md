---
'@owf/crypto': minor
---

`sha256`, `sha384`, `sha512`, `hasher` and `integrity` accept a `Uint8Array` as well as a `string` or `ArrayBuffer`, and hash only the array's own bytes, also for a subarray or a Node.js `Buffer`.
