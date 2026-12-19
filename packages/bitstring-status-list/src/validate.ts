import {
  errorMessageValue,
  parseWithSchema,
  prefixIssuePaths,
  type ValidationIssueInput,
  ValidationIssues,
} from '@owf/identity-common'
import type { z } from 'zod'
import { BitstringStatusList } from './bitstring-status-list'
import {
  BITSTRING_STATUS_LIST_VALIDATION_CODES,
  type BitstringStatusListValidationCode,
  type BitstringStatusListValidationContexts,
  BitstringStatusListValidationError,
} from './bitstring-status-list-error'
import { type BitstringStatusListEntry, zBitstringStatusListCredential, zBitstringStatusListEntry } from './schemas'

/** Section 3.2: 131,072, unless an ecosystem specification sets a different lower bound */
const DEFAULT_MINIMUM_NUMBER_OF_ENTRIES = 131_072

const MESSAGE = 'The credential status cannot be validated'

const ENCODED_LIST_PATH = ['statusListCredential', 'credentialSubject', 'encodedList']

const C = BITSTRING_STATUS_LIST_VALIDATION_CODES

/** Options of {@link validateBitstringStatusListEntry} */
export interface ValidateBitstringStatusListEntryOptions {
  /** The `BitstringStatusListEntry` in the `credentialStatus` of the credential to validate */
  credentialStatus: unknown
  /**
   * The status list credential that the `statusListCredential` URL of the entry dereferences to. Its proofs must be
   * verified first, which is up to the caller.
   */
  statusListCredential: unknown
  /**
   * The minimum number of entries of `statusSize` bits in the status list, 131,072 unless an ecosystem specification
   * sets a different lower bound
   */
  minimumNumberOfEntries?: number
  /** The maximum size in bytes the bitstring may expand to, 16 MiB by default */
  maxDecompressedBytes?: number
}

/** The result of {@link validateBitstringStatusListEntry} */
export interface ValidateBitstringStatusListEntryResult {
  /** The status of the credential */
  status: number
  /** The `statusPurpose` of the entry */
  purpose: string
  /**
   * Whether the status is 0. What another status means depends on the purpose: for `revocation` the credential is
   * revoked, for `refresh` an updated credential is available.
   */
  valid: boolean
  /** For the purpose `message`, the message of the status */
  message?: string
}

type Issue = ValidationIssueInput<BitstringStatusListValidationCode, BitstringStatusListValidationContexts>

function fail(issue: Issue): never {
  const issues = new ValidationIssues<BitstringStatusListValidationCode, BitstringStatusListValidationContexts>()
  issues.add(issue)
  throw new BitstringStatusListValidationError(MESSAGE, { issues: issues.issues })
}

function parse<Schema extends z.ZodType>(schema: Schema, value: unknown, path: string): z.output<Schema> {
  const result = parseWithSchema<Schema, BitstringStatusListValidationCode, BitstringStatusListValidationContexts>(
    schema,
    value,
    { codes: C }
  )
  if (!result.success) {
    // Section 3: a value that doesn't meet the requirements of section 2 is a MALFORMED_VALUE_ERROR
    throw new BitstringStatusListValidationError(MESSAGE, { issues: prefixIssuePaths(path, result.issues) })
  }
  return result.data
}

// The messages come from the entry, which the issuer can't change after issuance, not from the status list credential
// as section 2.2 still says (w3c/vc-bitstring-status-list#175). Section 2.1: without a `statusMessage`, the messages
// of the statuses 0 and 1 are `unset` and `set`.
function messageOf(entry: BitstringStatusListEntry, status: number): string | undefined {
  if (!entry.statusMessage) return status === 0 ? 'unset' : 'set'
  return entry.statusMessage.find((element) => Number.parseInt(element.status.slice(2), 16) === status)?.message
}

/**
 * Validate the status of a credential with the Validate Algorithm of W3C Bitstring Status List v1.0 section 3.2:
 * read the status of its `BitstringStatusListEntry` from the status list credential.
 *
 * Dereferencing the `statusListCredential` URL of the entry and verifying the proofs of the status list credential are
 * up to the caller, as is deciding whether to trust its issuer, which may be another issuer than that of the
 * credential.
 *
 * @throws BitstringStatusListValidationError with the issues of the check that fails:
 *   - the entry or the status list credential is malformed, a MALFORMED_VALUE_ERROR: a schema issue, with its path
 *     below `credentialStatus` or `statusListCredential`, or `invalid_encoded_list`
 *   - `status_purpose_mismatch`, a STATUS_VERIFICATION_ERROR
 *   - `status_list_too_short`, a STATUS_LIST_LENGTH_ERROR
 *   - `index_out_of_range`, a RANGE_ERROR
 * @throws BitstringStatusListError if `maxDecompressedBytes` is not a number of 0 or more.
 */
export function validateBitstringStatusListEntry({
  credentialStatus,
  statusListCredential,
  minimumNumberOfEntries = DEFAULT_MINIMUM_NUMBER_OF_ENTRIES,
  maxDecompressedBytes,
}: ValidateBitstringStatusListEntryOptions): ValidateBitstringStatusListEntryResult {
  const entry = parse(zBitstringStatusListEntry, credentialStatus, 'credentialStatus')
  const { credentialSubject } = parse(zBitstringStatusListCredential, statusListCredential, 'statusListCredential')

  // A status list credential can have one status list for several purposes (Appendix A.4)
  const statusPurposes = Array.isArray(credentialSubject.statusPurpose)
    ? credentialSubject.statusPurpose
    : [credentialSubject.statusPurpose]
  if (!statusPurposes.includes(entry.statusPurpose)) {
    fail({
      code: C.STATUS_PURPOSE_MISMATCH,
      path: ['credentialStatus', 'statusPurpose'],
      message: `'${errorMessageValue(entry.statusPurpose)}' is not a statusPurpose of the status list credential`,
      context: { statusPurpose: entry.statusPurpose, statusPurposes },
    })
  }

  let statusList: BitstringStatusList
  try {
    statusList = BitstringStatusList.fromEncodedList(credentialSubject.encodedList, {
      statusSize: entry.statusSize,
      maxDecompressedBytes,
    })
  } catch (error) {
    if (!(error instanceof BitstringStatusListValidationError)) throw error
    throw new BitstringStatusListValidationError(MESSAGE, {
      issues: error.issues.map((issue) => ({ ...issue, path: [...ENCODED_LIST_PATH, ...issue.path] })),
    })
  }

  const { numberOfEntries } = statusList
  if (numberOfEntries < minimumNumberOfEntries) {
    fail({
      code: C.STATUS_LIST_TOO_SHORT,
      path: ENCODED_LIST_PATH,
      message: `The status list has ${numberOfEntries} entries, fewer than the minimum of ${minimumNumberOfEntries}`,
      context: { numberOfEntries, minimumNumberOfEntries },
    })
  }

  // A statusListIndex beyond the safe integers becomes a number at least as large, so it is out of range too
  const index = Number(entry.statusListIndex)
  if (index >= numberOfEntries) {
    fail({
      code: C.INDEX_OUT_OF_RANGE,
      path: ['credentialStatus', 'statusListIndex'],
      message: `${errorMessageValue(entry.statusListIndex)} is not an index of a status list of ${numberOfEntries} entries`,
      context: { statusListIndex: entry.statusListIndex, numberOfEntries },
    })
  }

  const status = statusList.getStatus(index)
  return {
    status,
    purpose: entry.statusPurpose,
    valid: status === 0,
    ...(entry.statusPurpose === 'message' ? { message: messageOf(entry, status) } : {}),
  }
}
