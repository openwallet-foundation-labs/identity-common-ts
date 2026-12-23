---
'@owf/identity-common': minor
---

A fetch that timed out has the `fetch_failed` failure `timeout`, so it can be told apart from a request that failed.

**Breaking:** a timeout is no longer the failure `request`, and `isFetchFailedRequestError` returns `false` for it.
