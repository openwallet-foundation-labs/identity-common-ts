---
'@owf/identity-common': minor
'@owf/token-status-list': minor
'@owf/mdoc': patch
'@sd-jwt/core': patch
'@sd-jwt/sd-jwt-vc': patch
'@openid4vc/utils': minor
'@owf/eudi-registration-certificate': minor
---

A failed fetch of an external resource is reported with the new validation code `fetch_failed`. Its context has the `type` of resource, the `url` and the `failure` (`request`, `status`, `too_large` or `content_type`). Its message includes the reason, e.g. `fetch failed (getaddrinfo ENOTFOUND example.org)`, but not the `url`.

- `fetchStatusList` and `IdentifierListCwt.fetch` throw an error with this issue, and a failed mdoc status check has it in its `issues`.
- SD-JWT VC verification reports it as `STATUS_LIST_FETCH_FAILED` instead of `STATUS_VERIFICATION_FAILED`.
- `errorMessageWithCause` gives the message of an error with that of its `cause`.
- `isFetchFailedRequestError` tells whether an error of `fetchWithLimits` or `fetchAndParse` is for a request that failed, e.g. on DNS or the connection, rather than for the response it got.

**Breaking:** `fetchWithLimits`, `fetchAndParse` and the `@openid4vc/utils` fetchers throw an `IdentityCommonError` with the `fetch` error as `cause`, instead of that error or a `FetchError`. `fetchStatusList` throws a `StatusListValidationError` instead of a `StatusListError`. The registration certificate code `status_list_unavailable` is now `fetch_failed`. Check for it with `findIssue('fetch_failed')`.
