---
'@owf/bitstring-status-list': patch
---

New package for W3C Bitstring Status List v1.0.

- `validateBitstringStatusListEntry` runs the Validate Algorithm (section 3.2) on a `BitstringStatusListEntry` and the status list credential it refers to, and returns the `status`, the `purpose`, whether it is `valid`, and for the purpose `message` the `message`. Its issue codes stand for the errors of the specification, e.g. `status_list_too_short` for a STATUS_LIST_LENGTH_ERROR. Verifying the status list credential is up to the caller.
- `BitstringStatusList` creates a status list, reads one from its `encodedList`, and gets and sets the status of an entry of `statusSize` bits. Expanding an `encodedList` stops at 16 MiB by default.
- `zBitstringStatusListEntry`, `zBitstringStatusListCredentialSubject` and `zBitstringStatusListCredential` check what sections 2.1 and 2.2 require.
