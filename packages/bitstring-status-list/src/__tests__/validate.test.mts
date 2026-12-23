import { describe, expect, it } from 'vitest'
import {
  BitstringStatusList,
  BitstringStatusListError,
  BitstringStatusListValidationError,
  type BitstringStatusListValidationIssue,
  type ValidateBitstringStatusListEntryOptions,
  validateBitstringStatusListEntry,
} from '../index'

// W3C Bitstring Status List v1.0 Appendix A.1
const ENTRY = {
  id: 'https://example.com/credentials/status/3#94567',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '94567',
  statusListCredential: 'https://example.com/credentials/status/3',
}

// Appendix A.2
const STATUS_LIST_CREDENTIAL = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.w3.org/ns/credentials/examples/v2'],
  id: 'https://example.com/credentials/status/3',
  type: ['VerifiableCredential', 'BitstringStatusListCredential'],
  issuer: 'did:example:12345',
  validFrom: '2021-04-05T14:27:40Z',
  credentialSubject: {
    id: 'https://example.com/status/3#list',
    type: 'BitstringStatusList',
    statusPurpose: 'revocation',
    encodedList: 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA',
  },
}

const ENCODED_LIST_PATH = ['statusListCredential', 'credentialSubject', 'encodedList']

function credentialWith(credentialSubject: Record<string, unknown>) {
  return {
    ...STATUS_LIST_CREDENTIAL,
    credentialSubject: { ...STATUS_LIST_CREDENTIAL.credentialSubject, ...credentialSubject },
  }
}

/** An encodedList of a list of `statusSize` bits per entry, with the given statuses */
function encodedListOf(statuses: Record<number, number>, options?: { numberOfEntries?: number; statusSize?: number }) {
  const statusList = BitstringStatusList.create(options)
  for (const [index, status] of Object.entries(statuses)) statusList.setStatus(Number(index), status)
  return statusList.toEncodedList()
}

function validationIssues(options: ValidateBitstringStatusListEntryOptions): BitstringStatusListValidationIssue[] {
  try {
    validateBitstringStatusListEntry(options)
  } catch (error) {
    expect(error).toBeInstanceOf(BitstringStatusListValidationError)
    return (error as BitstringStatusListValidationError).issues
  }
  throw new Error('Expected the validation to fail')
}

// Section 3.2 Validate Algorithm
describe('validateBitstringStatusListEntry', () => {
  it('validates the credential of Appendix A.1 against the status list credential of Appendix A.2', () => {
    expect(
      validateBitstringStatusListEntry({ credentialStatus: ENTRY, statusListCredential: STATUS_LIST_CREDENTIAL })
    ).toEqual({ status: 0, purpose: 'revocation', valid: true })
  })

  it('gives a revoked credential the status 1, which is not valid', () => {
    const statusListCredential = credentialWith({ encodedList: encodedListOf({ 94567: 1 }) })

    expect(validateBitstringStatusListEntry({ credentialStatus: ENTRY, statusListCredential })).toEqual({
      status: 1,
      purpose: 'revocation',
      valid: false,
    })
    expect(
      validateBitstringStatusListEntry({
        credentialStatus: { ...ENTRY, statusListIndex: '94566' },
        statusListCredential,
      })
    ).toEqual({ status: 0, purpose: 'revocation', valid: true })
  })

  // Appendix A.4: one status list for several purposes
  it('validates entries of each purpose of a status list', () => {
    const statusListCredential = credentialWith({
      statusPurpose: ['revocation', 'suspension'],
      encodedList: encodedListOf({ 12345: 1 }),
    })

    expect(validateBitstringStatusListEntry({ credentialStatus: ENTRY, statusListCredential })).toMatchObject({
      purpose: 'revocation',
      valid: true,
    })
    expect(
      validateBitstringStatusListEntry({
        credentialStatus: { ...ENTRY, statusPurpose: 'suspension', statusListIndex: '12345' },
        statusListCredential,
      })
    ).toEqual({ status: 1, purpose: 'suspension', valid: false })
  })

  it('raises a STATUS_VERIFICATION_ERROR for a purpose the status list is not for', () => {
    expect(
      validationIssues({
        credentialStatus: { ...ENTRY, statusPurpose: 'suspension' },
        statusListCredential: STATUS_LIST_CREDENTIAL,
      })
    ).toEqual([
      {
        severity: 'error',
        code: 'status_purpose_mismatch',
        path: ['credentialStatus', 'statusPurpose'],
        message: "'suspension' is not a statusPurpose of the status list credential",
        context: { statusPurpose: 'suspension', statusPurposes: ['revocation'] },
      },
    ])
  })

  it('raises a STATUS_LIST_LENGTH_ERROR for a list of fewer entries than the minimum', () => {
    // 16KB, but 65,536 entries of 2 bits
    const statusListCredential = credentialWith({
      statusPurpose: 'message',
      encodedList: encodedListOf({}, { numberOfEntries: 65_536, statusSize: 2 }),
    })
    const credentialStatus = {
      ...ENTRY,
      statusPurpose: 'message',
      statusListIndex: '3',
      statusSize: 2,
      statusMessage: ['0x0', '0x1', '0x2', '0x3'].map((status) => ({ status, message: status })),
    }

    expect(validationIssues({ credentialStatus, statusListCredential })).toEqual([
      {
        severity: 'error',
        code: 'status_list_too_short',
        path: ENCODED_LIST_PATH,
        message: 'The status list has 65536 entries, fewer than the minimum of 131072',
        context: { numberOfEntries: 65_536, minimumNumberOfEntries: 131_072 },
      },
    ])
    // An ecosystem specification can set a different lower bound
    expect(
      validateBitstringStatusListEntry({ credentialStatus, statusListCredential, minimumNumberOfEntries: 65_536 })
    ).toEqual({ status: 0, purpose: 'message', valid: true, message: '0x0' })
  })

  it.each(['131072', '9007199254740993', '1'.repeat(400)])(
    'raises a RANGE_ERROR for the statusListIndex %s, which is not an index of the list',
    (statusListIndex) => {
      const [issue, ...rest] = validationIssues({
        credentialStatus: { ...ENTRY, statusListIndex },
        statusListCredential: STATUS_LIST_CREDENTIAL,
      })

      expect(rest).toEqual([])
      expect(issue).toMatchObject({
        code: 'index_out_of_range',
        path: ['credentialStatus', 'statusListIndex'],
        context: { statusListIndex, numberOfEntries: 131_072 },
      })
      expect(issue.message.length).toBeLessThan(300)
    }
  )

  it('reads a statusListIndex with leading zeros as its base 10 value', () => {
    const statusListCredential = credentialWith({ encodedList: encodedListOf({ 7: 1 }) })

    expect(
      validateBitstringStatusListEntry({ credentialStatus: { ...ENTRY, statusListIndex: '007' }, statusListCredential })
    ).toMatchObject({ status: 1, valid: false })
  })

  // Section 2.1, Example 2
  describe('the purpose message', () => {
    const credentialStatus = {
      ...ENTRY,
      statusPurpose: 'message',
      statusListIndex: '492847',
      statusSize: 2,
      statusMessage: [
        { status: '0x0', message: 'pending_review' },
        { status: '0x1', message: 'accepted' },
        { status: '0x2', message: 'rejected' },
        { status: '0x3', message: 'undefined' },
      ],
    }

    it('gives the message of the status, reading statusSize bits at the index', () => {
      const statusListCredential = credentialWith({
        statusPurpose: 'message',
        encodedList: encodedListOf({ 492846: 3, 492847: 2, 492848: 1 }, { numberOfEntries: 600_000, statusSize: 2 }),
      })

      expect(validateBitstringStatusListEntry({ credentialStatus, statusListCredential })).toEqual({
        status: 2,
        purpose: 'message',
        valid: false,
        message: 'rejected',
      })
    })

    it('gives the messages set and unset without a statusMessage', () => {
      const statusListCredential = credentialWith({ statusPurpose: 'message', encodedList: encodedListOf({ 1: 1 }) })
      const { statusSize: _, statusMessage: __, ...entry } = credentialStatus

      for (const [statusListIndex, message] of [
        ['0', 'unset'],
        ['1', 'set'],
      ]) {
        expect(
          validateBitstringStatusListEntry({
            credentialStatus: { ...entry, statusListIndex },
            statusListCredential,
          }).message
        ).toBe(message)
      }
    })
  })

  // Section 3: a value that does not meet a MUST of section 2 raises a MALFORMED_VALUE_ERROR
  describe('raises a MALFORMED_VALUE_ERROR', () => {
    it('for a malformed entry, with the path of the value in the entry', () => {
      expect(
        validationIssues({
          credentialStatus: { ...ENTRY, statusListIndex: '-1' },
          statusListCredential: STATUS_LIST_CREDENTIAL,
        })
      ).toMatchObject([{ code: 'invalid_format', path: ['credentialStatus', 'statusListIndex'] }])
      expect(
        validationIssues({
          credentialStatus: { ...ENTRY, statusSize: 2 },
          statusListCredential: STATUS_LIST_CREDENTIAL,
        })
      ).toMatchObject([{ code: 'missing_value', path: ['credentialStatus', 'statusMessage'] }])
    })

    it('for a malformed status list credential, with the path of the value in the credential', () => {
      expect(
        validationIssues({
          credentialStatus: ENTRY,
          statusListCredential: { ...STATUS_LIST_CREDENTIAL, type: ['VerifiableCredential'] },
        })
      ).toMatchObject([{ code: 'invalid_value', path: ['statusListCredential', 'type'] }])
      expect(
        validationIssues({ credentialStatus: ENTRY, statusListCredential: credentialWith({ type: 'StatusList2021' }) })
      ).toMatchObject([{ code: 'invalid_value', path: ['statusListCredential', 'credentialSubject', 'type'] }])
    })

    it('for an encodedList that is not GZIP-compressed, or expands to more than the maximum', () => {
      expect(
        validationIssues({
          credentialStatus: ENTRY,
          statusListCredential: credentialWith({
            encodedList: STATUS_LIST_CREDENTIAL.credentialSubject.encodedList.slice(1),
          }),
        })
      ).toMatchObject([{ code: 'invalid_encoded_list', path: ENCODED_LIST_PATH }])
      expect(
        validationIssues({
          credentialStatus: ENTRY,
          statusListCredential: STATUS_LIST_CREDENTIAL,
          maxDecompressedBytes: 1024,
        })
      ).toMatchObject([
        {
          code: 'invalid_encoded_list',
          path: ENCODED_LIST_PATH,
          message: 'The bitstring is larger than the maximum of 1024 bytes',
        },
      ])
    })
  })

  // With NaN or a value of another type, the check of the option would pass every list
  it.each([
    [{ now: new Date('not a date') }, 'now must be a valid date'],
    [{ now: null }, 'now must be a valid date'],
    [{ skewSeconds: -1 }, 'skewSeconds must be a finite number of 0 or more, but is -1'],
    [{ skewSeconds: Number.POSITIVE_INFINITY }, 'skewSeconds must be a finite number of 0 or more, but is Infinity'],
    [{ skewSeconds: '30' }, 'skewSeconds must be a finite number of 0 or more, but is 30'],
    [{ minimumNumberOfEntries: Number.NaN }, 'minimumNumberOfEntries must be a number of 0 or more, but is NaN'],
    [{ minimumNumberOfEntries: -1 }, 'minimumNumberOfEntries must be a number of 0 or more, but is -1'],
    [{ minimumNumberOfEntries: 'abc' }, 'minimumNumberOfEntries must be a number of 0 or more, but is abc'],
    [{ minimumNumberOfEntries: null }, 'minimumNumberOfEntries must be a number of 0 or more, but is null'],
    [{ maxDecompressedBytes: {} }, 'maxDecompressedBytes must be a number of 0 or more, but is [object Object]'],
  ])('rejects the option %j', (options, message) => {
    expect(() =>
      validateBitstringStatusListEntry({
        credentialStatus: ENTRY,
        statusListCredential: STATUS_LIST_CREDENTIAL,
        ...(options as Partial<ValidateBitstringStatusListEntryOptions>),
      })
    ).toThrow(new BitstringStatusListError(message))
  })

  // Section 2.2: validFrom and validUntil are the earliest and the latest point in time at which the status list is valid
  describe('checks the validity period of the status list', () => {
    const NOW = new Date('2026-01-01T00:00:00Z')
    const at = (offsetSeconds: number) => new Date(NOW.getTime() + offsetSeconds * 1000).toISOString()
    const optionsWith = (
      members: Record<string, unknown>,
      options: Partial<ValidateBitstringStatusListEntryOptions> = {}
    ): ValidateBitstringStatusListEntryOptions => ({
      credentialStatus: ENTRY,
      statusListCredential: { ...STATUS_LIST_CREDENTIAL, ...members },
      now: NOW,
      ...options,
    })

    it('rejects a list that is not valid yet', () => {
      expect(validationIssues(optionsWith({ validFrom: at(31) }))).toEqual([
        {
          severity: 'error',
          code: 'not_yet_valid',
          path: ['statusListCredential', 'validFrom'],
          message: `The status list credential is not valid before ${at(31)}`,
          context: { validFrom: new Date(at(31)) },
        },
      ])
    })

    it('rejects a list that is no longer valid', () => {
      expect(validationIssues(optionsWith({ validUntil: at(-31) }))).toEqual([
        {
          severity: 'error',
          code: 'expired',
          path: ['statusListCredential', 'validUntil'],
          message: `The status list credential is not valid after ${at(-31)}`,
          context: { expiredAt: new Date(at(-31)) },
        },
      ])
    })

    it('allows 30 seconds of clock skew by default, or skewSeconds', () => {
      expect(validateBitstringStatusListEntry(optionsWith({ validFrom: at(30), validUntil: at(30) }))).toMatchObject({
        valid: true,
      })
      expect(validateBitstringStatusListEntry(optionsWith({ validUntil: at(-30) }))).toMatchObject({ valid: true })

      expect(validationIssues(optionsWith({ validFrom: at(1) }, { skewSeconds: 0 }))).toMatchObject([
        { code: 'not_yet_valid' },
      ])
      expect(validationIssues(optionsWith({ validUntil: at(-1) }, { skewSeconds: 0 }))).toMatchObject([
        { code: 'expired' },
      ])
      expect(validateBitstringStatusListEntry(optionsWith({ validFrom: at(300) }, { skewSeconds: 300 }))).toMatchObject(
        {
          valid: true,
        }
      )
      expect(
        validateBitstringStatusListEntry(optionsWith({ validUntil: at(-300) }, { skewSeconds: 300 }))
      ).toMatchObject({ valid: true })
      expect(validationIssues(optionsWith({ validUntil: at(-301) }, { skewSeconds: 300 }))).toMatchObject([
        { code: 'expired' },
      ])
    })

    // XML Schema 1.1 Part 2 section 3.3.7: the offset and 24:00:00 are part of the time
    it('compares the times, not the strings', () => {
      // An hour before and an hour after NOW, though the strings sort the other way round
      expect(
        validateBitstringStatusListEntry(
          optionsWith({ validFrom: '2026-01-01T01:00:00+02:00', validUntil: '2025-12-31T23:00:00-02:00' })
        )
      ).toMatchObject({ valid: true })
      expect(
        validateBitstringStatusListEntry(optionsWith({ validUntil: '2025-12-31T24:00:00Z' }, { skewSeconds: 0 }))
      ).toMatchObject({ valid: true })
    })

    it('checks them at the time of the call by default', () => {
      expect(
        validationIssues({ ...optionsWith({ validUntil: '2022-01-01T00:00:00Z' }), now: undefined })
      ).toMatchObject([{ code: 'expired' }])
      expect(validationIssues({ ...optionsWith({ validFrom: '9999-01-01T00:00:00Z' }), now: undefined })).toMatchObject(
        [{ code: 'not_yet_valid' }]
      )
    })

    it('checks them before the status', () => {
      expect(
        validationIssues(
          optionsWith({ validUntil: at(-31) }, { credentialStatus: { ...ENTRY, statusPurpose: 'suspension' } })
        )
      ).toMatchObject([{ code: 'expired' }])
    })
  })

  it('checks the purpose before it expands the bitstring', () => {
    expect(
      validationIssues({
        credentialStatus: { ...ENTRY, statusPurpose: 'suspension' },
        statusListCredential: credentialWith({ encodedList: 'u' }),
      })
    ).toMatchObject([{ code: 'status_purpose_mismatch' }])
  })

  it('names the issues in the message of the error', () => {
    expect(() =>
      validateBitstringStatusListEntry({
        credentialStatus: { ...ENTRY, statusListIndex: '131072' },
        statusListCredential: STATUS_LIST_CREDENTIAL,
      })
    ).toThrow(
      'The credential status cannot be validated\n  - credentialStatus.statusListIndex: 131072 is not an index of a status list of 131072 entries (index_out_of_range)'
    )
  })
})
