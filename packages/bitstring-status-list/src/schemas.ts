import { addValidationIssue, zNonEmptyString, zUrl } from '@owf/identity-common'
import { z } from 'zod'
import { dateTimeStampToMs } from './date-time-stamp'

// Section 2.1: an integer of 0 or more, as a base 10 string
const STATUS_LIST_INDEX = /^[0-9]+$/
// Section 2.1: the hexadecimal value of a status, prefixed with 0x
const STATUS_VALUE = /^0x[0-9a-fA-F]+$/

/**
 * An element of the `statusMessage` of a {@link BitstringStatusListEntry}, which may have more members (W3C Bitstring
 * Status List v1.0 section 2.1)
 */
export const zBitstringStatusMessage = z.looseObject({
  /** The status, as a hexadecimal value prefixed with `0x`, e.g. `0x2` */
  status: z.string().regex(STATUS_VALUE, { message: 'Expected a hexadecimal value prefixed with 0x' }),
  /** A message to help developers debug, which should not be shown to end users */
  message: zNonEmptyString,
})

/** An element of the `statusMessage` of a {@link BitstringStatusListEntry} */
export type BitstringStatusMessage = z.output<typeof zBitstringStatusMessage>

/**
 * A `credentialStatus` entry of a credential whose status is in a Bitstring Status List (W3C Bitstring Status List
 * v1.0 section 2.1). It may have more members.
 *
 * `statusMessage` must have one element for each status of `statusSize` bits, which it must have when `statusSize` is
 * greater than 1, and no two elements may have the same status.
 */
export const zBitstringStatusListEntry = z
  .looseObject({
    /** A URL for the entry, which must not be the URL of the status list */
    id: zUrl.optional(),
    type: z.literal('BitstringStatusListEntry'),
    /** The purpose of the status, e.g. `revocation` or `suspension` */
    statusPurpose: zNonEmptyString,
    /** The index of the status in the status list, an integer of 0 or more as a base 10 string */
    statusListIndex: z
      .string()
      .regex(STATUS_LIST_INDEX, { message: 'Expected an integer of 0 or more, as a base 10 string' }),
    /** The URL of the status list credential */
    statusListCredential: zUrl,
    /** The size of a status in bits, 1 when it is absent */
    statusSize: z.number().int().positive().optional(),
    /** A message for each status. When it is absent and `statusSize` is 1, the messages are `unset` and `set`. */
    statusMessage: z.array(zBitstringStatusMessage).optional(),
    /** One or more URLs of material about the status */
    statusReference: z.union([zUrl, z.array(zUrl)]).optional(),
  })
  .superRefine((entry, ctx) => {
    if (entry.id !== undefined && entry.id === entry.statusListCredential) {
      addValidationIssue(ctx, {
        code: 'invalid_value',
        path: ['id'],
        message: 'Must not be the URL of the status list',
      })
    }

    const statusSize = entry.statusSize ?? 1
    if (!entry.statusMessage) {
      if (statusSize > 1) {
        addValidationIssue(ctx, {
          code: 'missing_value',
          path: ['statusMessage'],
          message: 'Required when statusSize is greater than 1',
          context: { expected: 'array' },
        })
      }
      return
    }

    const numberOfStatuses = 2 ** statusSize
    if (entry.statusMessage.length !== numberOfStatuses) {
      addValidationIssue(ctx, {
        code: 'invalid_value',
        path: ['statusMessage'],
        message: `Must have one element for each of the 2^${statusSize} statuses`,
      })
      return
    }

    // With one element for each status, no two elements may have the same status, else a status would have no message
    const statuses = new Set<number>()
    entry.statusMessage.forEach(({ status }, index) => {
      const value = Number.parseInt(status.slice(2), 16)
      if (value >= numberOfStatuses || statuses.has(value)) {
        addValidationIssue(ctx, {
          code: 'invalid_value',
          path: ['statusMessage', index, 'status'],
          message:
            value >= numberOfStatuses
              ? `Must be a status of ${statusSize} bits`
              : 'Must not be the status of another element',
        })
      }
      statuses.add(value)
    })
  })

/** A `credentialStatus` entry of a credential whose status is in a Bitstring Status List */
export type BitstringStatusListEntry = z.output<typeof zBitstringStatusListEntry>

/**
 * The `credentialSubject` of a status list credential, which is the status list (W3C Bitstring Status List v1.0
 * section 2.2). It may have more members.
 */
export const zBitstringStatusListCredentialSubject = z.looseObject({
  type: z.literal('BitstringStatusList'),
  /** One or more purposes of the statuses in the list */
  statusPurpose: z.union([zNonEmptyString, z.array(zNonEmptyString).min(1)]),
  /** The bitstring, GZIP-compressed and encoded as multibase base64url without padding */
  encodedList: zNonEmptyString,
  /** The time in milliseconds after which the status list should be fetched again */
  ttl: z.number().nonnegative().optional(),
})

/** The `credentialSubject` of a status list credential */
export type BitstringStatusListCredentialSubject = z.output<typeof zBitstringStatusListCredentialSubject>

// VCDM 2.0 section 4.9: an XML Schema dateTimeStamp, which has seconds and a time zone
const zDateTimeStamp = z.string().superRefine((value, ctx) => {
  if (dateTimeStampToMs(value) !== undefined) return
  addValidationIssue(ctx, {
    code: 'invalid_format',
    message: 'Expected an XML Schema dateTimeStamp, a date and time with seconds and a time zone',
    context: { format: 'dateTimeStamp' },
  })
})

/**
 * The members of a status list credential that W3C Bitstring Status List v1.0 section 2.2 defines: a `type` that
 * includes `BitstringStatusListCredential`, the `validFrom` and `validUntil` of the status list, and a single
 * `credentialSubject`, which is the status list. The other members are those of a verifiable credential, which this
 * schema does not check.
 */
export const zBitstringStatusListCredential = z
  .looseObject({
    type: z.union([zNonEmptyString, z.array(zNonEmptyString)]).superRefine((type, ctx) => {
      if ((Array.isArray(type) ? type : [type]).includes('BitstringStatusListCredential')) return
      addValidationIssue(ctx, { code: 'invalid_value', message: 'Must include BitstringStatusListCredential' })
    }),
    /** The earliest point in time at which the status list is valid */
    validFrom: zDateTimeStamp.optional(),
    /** The latest point in time at which the status list is valid */
    validUntil: zDateTimeStamp.optional(),
    credentialSubject: zBitstringStatusListCredentialSubject,
  })
  .superRefine(({ validFrom, validUntil }, ctx) => {
    // VCDM 2.0 section 4.9: validFrom is the same as or earlier than validUntil. A malformed one has its own issue.
    const from = validFrom === undefined ? undefined : dateTimeStampToMs(validFrom)
    const until = validUntil === undefined ? undefined : dateTimeStampToMs(validUntil)
    if (from === undefined || until === undefined || from <= until) return
    addValidationIssue(ctx, { code: 'invalid_value', path: ['validUntil'], message: 'Must not be before validFrom' })
  })

/** The members of a status list credential that W3C Bitstring Status List v1.0 section 2.2 defines */
export type BitstringStatusListCredential = z.output<typeof zBitstringStatusListCredential>
