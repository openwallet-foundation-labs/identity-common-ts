---
'@owf/token-status-list': minor
---

Every error of `@owf/token-status-list` has an issue with a specific code.

- An index allocator without indices left throws a `StatusListError` with the new code `status_list_full` and `{ totalStatuses }` as context, so an issuer can start a new status list.
- An argument that `StatusList`, the index allocators or `fetchStatusList` can't use is `invalid_argument`, with the `argument`, such as `bitsPerStatus`, `status` at the index of the status, `length`, `position`, `seed`, `hasher`, `encryptBlock` or `acceptedFormats`.
