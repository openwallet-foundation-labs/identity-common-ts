---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
'@openid4vc/openid4vp': patch
---

The error response for a request that does not validate tells the client why. The `errorResponse` of the `Oauth2ServerErrorResponseError` has a new `owf_validation_issues` with the `code` and `path` of each issue, and no keys or values of the request. `Oauth2ServerErrorResponseError.fromValidationIssues` takes the `schema` of the request to limit the `path` to its keys, and leaves out the `path` without it.

- The `error_description` for an invalid credential, deferred credential or notification request, transaction data or request object is now one line, as RFC 6749 Section 5.2 requires. It listed the issues before, which could contain keys of the request.
- `parseInteractiveAuthorizationRequest` throws the documented `Oauth2ServerErrorResponseError` with `invalid_request` for a request that does not validate, instead of a `ValidationError`.
