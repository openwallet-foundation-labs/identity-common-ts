---
'@owf/identity-common': patch
---

`findIssue` of `IdentityError` also takes a list of codes, and returns the first issue with one of them. With a `path` as second argument it only returns an issue at exactly that path, and `findIssue(undefined, path)` returns the first issue at the path, whatever its code.
