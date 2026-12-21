import { parseWithSchema } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import {
  zBitstringStatusListCredential,
  zBitstringStatusListCredentialSubject,
  zBitstringStatusListEntry,
} from '../index'

// W3C Bitstring Status List v1.0 Appendix A.1
const ENTRY = {
  id: 'https://example.com/credentials/status/3#94567',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '94567',
  statusListCredential: 'https://example.com/credentials/status/3',
}

// Section 2.1, Example 2, with the fourth status message its "..." leaves out
const MESSAGE_ENTRY = {
  id: 'https://example.com/credentials/status/8#492847',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'message',
  statusListIndex: '492847',
  statusSize: 2,
  statusListCredential: 'https://example.com/credentials/status/8',
  statusMessage: [
    { status: '0x0', message: 'pending_review' },
    { status: '0x1', message: 'accepted' },
    { status: '0x2', message: 'rejected' },
    { status: '0x3', message: 'undefined' },
  ],
  statusReference: 'https://example.org/status-dictionary/',
}

// Appendix A.2
const CREDENTIAL = {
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

function issuesOf(schema: Parameters<typeof parseWithSchema>[0], value: unknown) {
  const result = parseWithSchema(schema, value)
  if (result.success) throw new Error('Expected the value to be rejected')
  return result.issues.map(({ code, path, message }) => ({ code, path, message }))
}

describe('zBitstringStatusListEntry', () => {
  it('parses the entries of the examples of the specification, with their other members', () => {
    expect(zBitstringStatusListEntry.parse(ENTRY)).toEqual(ENTRY)
    expect(zBitstringStatusListEntry.parse(MESSAGE_ENTRY)).toEqual(MESSAGE_ENTRY)
    expect(zBitstringStatusListEntry.parse({ ...ENTRY, statusReference: [ENTRY.id], extra: 1 })).toMatchObject({
      extra: 1,
    })
    // A statusListCredential and an id may be any URL, e.g. a DID URL
    expect(
      zBitstringStatusListEntry.parse({ ...ENTRY, id: 'urn:uuid:1', statusListCredential: 'did:example:1#list' })
    ).toBeDefined()
  })

  it('accepts a statusMessage when statusSize is 1, with one message for each of the 2 statuses', () => {
    const statusMessage = [
      { status: '0x0', message: 'valid', extra: true },
      { status: '0x1', message: 'revoked' },
    ]
    expect(zBitstringStatusListEntry.parse({ ...ENTRY, statusMessage }).statusMessage).toEqual(statusMessage)
  })

  it.each([
    ['type', { type: 'StatusList2021Entry' }],
    ['statusPurpose', { statusPurpose: '' }],
    ['statusListIndex', { statusListIndex: '-1' }],
    ['statusListIndex', { statusListIndex: '1.5' }],
    ['statusListIndex', { statusListIndex: '0x10' }],
    ['statusListIndex', { statusListIndex: ' 1' }],
    ['statusListIndex', { statusListIndex: '' }],
    ['statusListIndex', { statusListIndex: 94567 }],
    ['statusListCredential', { statusListCredential: 'not a url' }],
    ['statusListCredential', { statusListCredential: ' https://example.com/credentials/status/3' }],
    ['statusSize', { statusSize: 0 }],
    ['statusSize', { statusSize: 1.5 }],
    ['statusSize', { statusSize: '1' }],
    ['statusReference', { statusReference: ['https://example.org', 'not a url'] }],
  ])('rejects an invalid %s', (member, value) => {
    const [issue, ...rest] = issuesOf(zBitstringStatusListEntry, { ...ENTRY, ...value })
    expect(rest).toEqual([])
    expect(issue.path[0]).toBe(member)
  })

  it('rejects an entry without one of its required members', () => {
    expect(issuesOf(zBitstringStatusListEntry, {}).map(({ code, path }) => ({ code, path }))).toEqual([
      { code: 'missing_value', path: ['type'] },
      { code: 'missing_value', path: ['statusPurpose'] },
      { code: 'missing_value', path: ['statusListIndex'] },
      { code: 'missing_value', path: ['statusListCredential'] },
    ])
  })

  // Section 2.1: the id is not the URL of the status list
  it('rejects an id that is the URL of the status list', () => {
    expect(issuesOf(zBitstringStatusListEntry, { ...ENTRY, id: ENTRY.statusListCredential })).toEqual([
      { code: 'invalid_value', path: ['id'], message: 'Must not be the URL of the status list' },
    ])
  })

  // Section 2.1: statusMessage must be present when statusSize is greater than 1, with one element for each status
  describe('statusMessage', () => {
    it('is required when statusSize is greater than 1', () => {
      const { statusMessage: _, ...entry } = MESSAGE_ENTRY
      expect(issuesOf(zBitstringStatusListEntry, entry)).toEqual([
        { code: 'missing_value', path: ['statusMessage'], message: 'Required when statusSize is greater than 1' },
      ])
    })

    it.each([
      ['fewer', MESSAGE_ENTRY.statusMessage.slice(0, 3), 2],
      ['more', [...MESSAGE_ENTRY.statusMessage, { status: '0x4', message: 'more' }], 2],
      ['fewer', MESSAGE_ENTRY.statusMessage.slice(0, 1), 1],
    ])('rejects %s elements than statuses', (_, statusMessage, statusSize) => {
      expect(issuesOf(zBitstringStatusListEntry, { ...MESSAGE_ENTRY, statusMessage, statusSize })).toEqual([
        {
          code: 'invalid_value',
          path: ['statusMessage'],
          message: `Must have one element for each of the 2^${statusSize} statuses`,
        },
      ])
    })

    it('rejects a statusSize for which no statusMessage can have an element for each status', () => {
      expect(issuesOf(zBitstringStatusListEntry, { ...MESSAGE_ENTRY, statusSize: 2000 })).toMatchObject([
        { code: 'invalid_value', path: ['statusMessage'] },
      ])
    })

    it('rejects a status that is not of statusSize bits, or is the status of another element', () => {
      const statusMessage = [
        { status: '0x0', message: 'a' },
        { status: '0x4', message: 'b' },
        { status: '0x2', message: 'c' },
        { status: '0x02', message: 'd' },
      ]
      expect(issuesOf(zBitstringStatusListEntry, { ...MESSAGE_ENTRY, statusMessage })).toEqual([
        { code: 'invalid_value', path: ['statusMessage', 1, 'status'], message: 'Must be a status of 2 bits' },
        {
          code: 'invalid_value',
          path: ['statusMessage', 3, 'status'],
          message: 'Must not be the status of another element',
        },
      ])
    })

    it.each([
      [{ status: '3', message: 'a' }, 'status'],
      [{ status: '0X3', message: 'a' }, 'status'],
      [{ status: '0x', message: 'a' }, 'status'],
      [{ status: '0x3' }, 'message'],
      [{ status: '0x3', message: '' }, 'message'],
    ])('rejects the element %j', (element, member) => {
      const statusMessage = [...MESSAGE_ENTRY.statusMessage.slice(0, 3), element]
      const [issue, ...rest] = issuesOf(zBitstringStatusListEntry, { ...MESSAGE_ENTRY, statusMessage })
      expect(rest).toEqual([])
      expect(issue.path).toEqual(['statusMessage', 3, member])
    })
  })
})

describe('zBitstringStatusListCredentialSubject', () => {
  it('parses the credential subject of the example of Appendix A.2, with a ttl', () => {
    const credentialSubject = { ...CREDENTIAL.credentialSubject, ttl: 300_000 }
    expect(zBitstringStatusListCredentialSubject.parse(credentialSubject)).toEqual(credentialSubject)
  })

  // Section 2.2: statusPurpose is one or more strings
  it('accepts more than one statusPurpose', () => {
    const statusPurpose = ['revocation', 'suspension']
    expect(
      zBitstringStatusListCredentialSubject.parse({ ...CREDENTIAL.credentialSubject, statusPurpose }).statusPurpose
    ).toEqual(statusPurpose)
  })

  it.each([
    ['type', { type: 'StatusList2021' }],
    ['statusPurpose', { statusPurpose: [] }],
    ['statusPurpose', { statusPurpose: ['revocation', ''] }],
    ['encodedList', { encodedList: undefined }],
    ['ttl', { ttl: -1 }],
    ['ttl', { ttl: '300000' }],
  ])('rejects an invalid %s', (member, value) => {
    const [issue] = issuesOf(zBitstringStatusListCredentialSubject, { ...CREDENTIAL.credentialSubject, ...value })
    expect(issue.path[0]).toBe(member)
  })
})

describe('zBitstringStatusListCredential', () => {
  it('parses the status list credential of the example of Appendix A.2', () => {
    expect(zBitstringStatusListCredential.parse(CREDENTIAL)).toEqual(CREDENTIAL)
  })

  // Section 2.1: the status list credential has a type that includes BitstringStatusListCredential
  it('rejects a credential whose type does not include BitstringStatusListCredential', () => {
    for (const type of [['VerifiableCredential'], 'VerifiableCredential']) {
      expect(issuesOf(zBitstringStatusListCredential, { ...CREDENTIAL, type })).toEqual([
        { code: 'invalid_value', path: ['type'], message: 'Must include BitstringStatusListCredential' },
      ])
    }
  })

  it('rejects a credential with more than one credential subject', () => {
    const [issue] = issuesOf(zBitstringStatusListCredential, {
      ...CREDENTIAL,
      credentialSubject: [CREDENTIAL.credentialSubject],
    })
    expect(issue).toMatchObject({ code: 'invalid_type', path: ['credentialSubject'] })
  })

  // Section 2.2, and VCDM 2.0 section 4.9: an XML Schema dateTimeStamp has seconds and a time zone
  it.each([
    '2021-04-05T14:27:40Z',
    '2021-04-05T14:27:40.123+02:00',
    '2021-04-05T14:27:40-14:00',
    '2021-04-05T24:00:00Z',
  ])('accepts the validFrom and validUntil %s', (value) => {
    const credential = { ...CREDENTIAL, validFrom: value, validUntil: value }
    expect(zBitstringStatusListCredential.parse(credential)).toEqual(credential)
  })

  it.each([
    '2021-04-05',
    '2021-04-05T14:27:40',
    '2021-04-05T14:27Z',
    '2021-02-30T14:27:40Z',
    '2021-04-05T14:27:40+14:01',
    '2016-12-31T23:59:60Z',
    1617632860,
  ])('rejects the validFrom and validUntil %j', (value) => {
    expect(
      issuesOf(zBitstringStatusListCredential, { ...CREDENTIAL, validFrom: value, validUntil: value }).map(
        ({ code, path }) => ({ code, path })
      )
    ).toEqual([
      { code: typeof value === 'number' ? 'invalid_type' : 'invalid_format', path: ['validFrom'] },
      { code: typeof value === 'number' ? 'invalid_type' : 'invalid_format', path: ['validUntil'] },
    ])
  })

  // VCDM 2.0 section 4.9: validFrom is the same as or earlier than validUntil
  it('rejects a validUntil before the validFrom', () => {
    expect(
      issuesOf(zBitstringStatusListCredential, {
        ...CREDENTIAL,
        validFrom: '2021-04-05T14:27:40Z',
        validUntil: '2021-04-05T16:27:39+02:00',
      })
    ).toEqual([{ code: 'invalid_value', path: ['validUntil'], message: 'Must not be before validFrom' }])
    expect(
      zBitstringStatusListCredential.parse({
        ...CREDENTIAL,
        validFrom: '2021-04-05T14:27:40Z',
        validUntil: '2021-04-05T16:27:40+02:00',
      })
    ).toMatchObject({ validUntil: '2021-04-05T16:27:40+02:00' })
  })

  // A date without a time is a malformed validFrom, even one that would be after the validUntil
  it('does not compare a malformed validFrom with the validUntil', () => {
    expect(
      issuesOf(zBitstringStatusListCredential, {
        ...CREDENTIAL,
        validFrom: '2021-04-06',
        validUntil: '2021-04-05T14:27:40Z',
      })
    ).toMatchObject([{ code: 'invalid_format', path: ['validFrom'] }])
  })
})
