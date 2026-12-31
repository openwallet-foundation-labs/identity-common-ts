---
'@owf/mdoc': minor
---

**Breaking:** The `onCheck` and `verificationCallback` options are removed. Verification reports failed checks as typed issues.

- The `verify` methods still throw a `VerificationError` by default. They now run every check first, and `issues` of the error has all that failed, with a `code`, `path`, `message` and `context`. `VerificationError.assessment` is removed.
- To not throw, call the new counterpart, which returns the result with `valid` and `issues`: `Verifier.safeVerifyDeviceResponse`, `Holder.safeVerifyIssuerSigned`, `Holder.safeVerifyDeviceRequest`, `IsoMdocDcApi.safeParseRequest`, `IsoMdocDcApi.safeVerifyResponse` (in its `verificationResult`), and `safeVerify` of `DeviceResponse`, `IssuerSigned`, `IssuerAuth`, `DeviceAuth` and `ReaderAuth`. Check `valid` before you use the result.
- Each entry of `documents` has the `valid` and `issues` of that document. `DeviceAuth.verify` returns a result instead of nothing.

To migrate, replace a callback that collects the checks with the `safe` method:

```ts
// Before
const checks = []
await Verifier.verifyDeviceResponse({ ...options, onCheck: (check) => checks.push(check) }, context)
const failed = checks.filter((check) => check.status === 'FAILED')

// After
const { valid, issues } = await Verifier.safeVerifyDeviceResponse(options, context)
const failed = issues.filter((issue) => issue.severity === 'error')
```

| Before | After |
| --- | --- |
| `status` `FAILED` or `WARNING` | `severity` `error` or `warning` |
| `status` `PASSED` | no issue. Passed checks are not reported |
| `check`, `category` | `code` and `path`, e.g. `invalid_signature` at `['documents', 0, 'issuerSigned', 'issuerAuth', 'signature']` |
| `reason` | `message` |
| `result` of type `deviceRequestMatch` | `context.match` of `unsatisfied_device_request`, or `deviceRequestMatch` of the result |
| `result` of type `statusListEntryNotValid` | `context` of `status_not_valid` |
| `result` of type `identifierListEntryRevoked` | `context` of `identifier_revoked` |
| `issues` with `fetch_failed` | an issue with `fetch_failed` of its own |
| `issues` of another status failure | `context.issues` of `status_unverified` |
| `reportDeviceRequestMatch(match, onCheck)` | `validateDeviceRequestMatch(match)`, which returns `{ valid, issues }` |

The types `VerificationCallback`, `VerificationAssessment` and `VerificationAssessmentResult`, and `defaultVerificationCallback` and `onCategoryCheck` are removed.

The status list or identifier list of a document is no longer fetched when any other check of that document failed (Token Status List Section 8.3). With a callback that did not throw, a failed device authentication, docType or digest check did not prevent it. A crypto callback that throws while verifying the issuer signature fails the check with `invalid_signature` instead of rejecting.
