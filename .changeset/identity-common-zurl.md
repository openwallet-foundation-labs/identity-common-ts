---
'@owf/identity-common': patch
---

The new `zUrl` schema accepts an absolute URL, such as an `https` URL or a DID URL, and keeps it as given. Unlike `z.url()`, which trims the value and drops a tab or line break in it, it rejects a value with whitespace, a control character, a backslash or an invisible character such as a zero-width space anywhere (RFC 3986 section 2), with an `invalid_format` issue.
