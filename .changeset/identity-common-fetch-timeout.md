---
'@owf/identity-common': minor
---

A fetch that timed out has the `fetch_failed` failure `timeout`, so it can be told apart from a request that failed. `isFetchFailedError(error, ['request', 'timeout'])` tells whether an error of `fetchWithLimits` or `fetchAndParse` has one of the given failures.

**Breaking:** a timeout is no longer the failure `request`, and `isFetchFailedRequestError` returns `false` for it.
