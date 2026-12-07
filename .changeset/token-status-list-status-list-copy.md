---
'@owf/token-status-list': minor
---

`statusList` of a `StatusList` returns a copy of the statuses, typed `readonly number[]`. A status written to the returned array, as in `list.statusList[3] = 1`, did not set `isModified`, so a `StatusListCbor` or `StatusListCwt` kept and signed its old compressed list. The constructor also copies the array it is given.

Every `StatusList` now keeps its statuses in the byte array of Token Status List draft 16 § 4.1, also one created from an array. It takes `bitsPerStatus` bits per status, where the array took about 8 bytes.

**Breaking:** a write to the array of `statusList` no longer changes the list, and no longer compiles. Neither does a write to the array a `StatusList` was created from. Use `setStatus(index, value)`. Each read of `statusList` makes a new copy, so read it once and not inside a loop. A `StatusList` no longer has a `_statusList` property, so `JSON.stringify` and a deep equality of two lists no longer include the statuses: use `statusList` or `encodeStatusListIntoByteArray()`.
