import 'reflect-metadata'
import { X509Certificate } from '@peculiar/x509'
import { describe, expect, expectTypeOf, test } from 'vitest'
import {
  CoseKey,
  DateOnly,
  DeviceKey,
  type EudiPidElements,
  InvalidDataElementsError,
  Issuer,
  IssuerSigned,
  IssuerSignedBuilder,
  type MdlElements,
  SignatureAlgorithm,
  zEudiPidElements,
  zMdlElements,
} from '../..'
import { DEVICE_JWK_PUBLIC, ISSUER_CERTIFICATE, ISSUER_PRIVATE_KEY_JWK } from '../config'
import { mdocContext } from '../context'
import { issuerSignedBytes } from '../examples/bdr/issuerSigned'
import { mdlElements } from '../mdl-elements'

const mdlDocType = 'org.iso.18013.5.1.mDL'
const mdlNamespace = 'org.iso.18013.5.1'
const pid = 'eu.europa.ec.eudi.pid.1'

// The example values of PID Rulebook 1.7, section 2
const pidElements = {
  family_name: "'t Hart",
  given_name: 'Jan Wijnand',
  birth_date: new DateOnly('1978-02-12'),
  place_of_birth: { locality: 'Amsterdam' },
  nationality: ['NL'],
  issuing_authority: 'Rijksdienst voor Identiteitsgegevens',
  issuing_country: 'NL',
} satisfies EudiPidElements

const optionalPidElements = {
  portrait: new Uint8Array(),
  resident_address: 'Rietveld 1, 2312 JD, Leiden',
  resident_country: 'NL',
  personal_administrative_number: '123456782',
  given_name_birth: 'Björn',
  sex: 5,
  email_address: 'wijnandthart@example.com',
  mobile_phone_number: '+31123456789',
  expiry_date: new Date('2035-12-19T00:00:00Z'),
  issuance_date: new DateOnly('2025-12-19'),
  issuing_jurisdiction: 'NL-ZH',
  trust_anchor: 'https://example.com/trustanchors/pid/',
  attestation_legal_category: 'PID',
} satisfies Partial<EudiPidElements>

const issue = async (docType: string, namespaces: Record<string, Record<string, unknown> | Map<string, unknown>>) => {
  const builder = new IssuerSignedBuilder(docType, mdocContext)
  for (const [namespace, elements] of Object.entries(namespaces)) builder.addIssuerNamespace(namespace, elements)

  const signed = new Date(Date.now() - 60_000)
  return builder.sign({
    signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
    certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
    algorithm: SignatureAlgorithm.ES256,
    digestAlgorithm: 'SHA-256',
    deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
    validityInfo: { signed, validFrom: signed, validUntil: new Date(Date.now() + 60_000) },
  })
}

const issuesOf = async (issuing: Promise<unknown>) => {
  const error = await issuing.then(
    () => undefined,
    (error) => error
  )
  expect(error).toBeInstanceOf(InvalidDataElementsError)
  return (error as InvalidDataElementsError).issues.map(({ code, path }) => ({ code, path }))
}

describe('issuing an mDL (ISO/IEC 18013-5 7.2)', () => {
  test.each<[string, Record<string, unknown>]>([
    ['only the required elements', {}],
    ['no driving privileges', { driving_privileges: [] }],
    ['a date-time as expiry date', { expiry_date: new Date('2028-09-30T00:00:00Z') }],
    ['a driving privilege as a Map', { driving_privileges: [new Map([['vehicle_category_code', 'B']])] }],
    ['driving privilege codes', { driving_privileges: [{ vehicle_category_code: 'B', codes: [{ code: '01' }] }] }],
    ['age attestations', { age_over_00: true, age_over_18: true, age_over_99: false }],
    ['a jurisdiction in the issuing country', { issuing_jurisdiction: 'US-NY' }],
    ['150 characters', { family_name: 'ö'.repeat(150) }],
  ])('accepts %s', async (_, elements) => {
    const issuerSigned = await issue(mdlDocType, { [mdlNamespace]: { ...mdlElements, ...elements } })
    expect(IssuerSigned.decode(issuerSigned.encode()).getPrettyClaims(mdlNamespace)).toHaveProperty('family_name')
  })

  test.each<[string, Record<string, unknown>, string, Array<string | number>]>([
    ['an empty name', { family_name: '' }, 'too_small', ['family_name']],
    ['a name of 151 characters', { family_name: 'a'.repeat(151) }, 'invalid_value', ['family_name']],
    ['a name that is not Latin-1', { family_name: 'Łuk' }, 'invalid_format', ['family_name']],
    ['a control character', { family_name: 'a\nb' }, 'invalid_format', ['family_name']],
    ['a date as text', { birth_date: '1990-01-01' }, 'invalid_type', ['birth_date']],
    ['a date-time as birth date', { birth_date: new Date() }, 'invalid_type', ['birth_date']],
    ['an invalid date', { birth_date: new DateOnly('nope') }, 'invalid_value', ['birth_date']],
    ['a portrait as text', { portrait: 'bstr' }, 'invalid_type', ['portrait']],
    ['an empty portrait', { portrait: new Uint8Array() }, 'invalid_value', ['portrait']],
    ['an alpha-3 country', { issuing_country: 'USA' }, 'invalid_format', ['issuing_country']],
    ['a sex only the PID has', { sex: 3 }, 'invalid_value', ['sex']],
    ['a fraction as height', { height: 180.5 }, 'invalid_type', ['height']],
    ['an unknown eye colour', { eye_colour: 'gray' }, 'invalid_value', ['eye_colour']],
    ['an age attestation that is not a boolean', { age_over_18: 1 }, 'invalid_type', ['age_over_18']],
    ['an age attestation with three digits', { age_over_100: true }, 'unrecognized_keys', []],
    ['an element that is not defined', { first_name: 'John' }, 'unrecognized_keys', []],
    ['undefined for an optional element', { sex: undefined }, 'missing_value', ['sex']],
    ['a jurisdiction of another country', { issuing_jurisdiction: 'CA-ON' }, 'invalid_value', ['issuing_jurisdiction']],
    [
      'a driving privilege without a category',
      { driving_privileges: [new Map()] },
      'missing_value',
      ['driving_privileges', 0, 'vehicle_category_code'],
    ],
    [
      'empty driving privilege codes',
      { driving_privileges: [{ vehicle_category_code: 'B', codes: [] }] },
      'too_small',
      ['driving_privileges', 0, 'codes'],
    ],
  ])('rejects %s', async (_, elements, code, path) => {
    const issues = await issuesOf(issue(mdlDocType, { [mdlNamespace]: { ...mdlElements, ...elements } }))
    expect(issues).toEqual([{ code, path }])
  })

  test('rejects each missing required element', async () => {
    const required = Object.keys(mdlElements).map((element) => ({ code: 'missing_value', path: [element] }))
    expect(await issuesOf(issue(mdlDocType, { [mdlNamespace]: {} }))).toEqual(required)
    // The namespace is not there at all
    expect(await issuesOf(issue(mdlDocType, { 'org.example': { a: 1 } }))).toEqual(required)
  })

  test('the error does not have the value of the element', async () => {
    await expect(issue(mdlDocType, { [mdlNamespace]: { ...mdlElements, sex: 'secret' } })).rejects.toThrow(
      expect.objectContaining({ message: expect.not.stringContaining('secret') })
    )
  })

  test('accepts elements added in parts, as a Map, next to a namespace without a schema', async () => {
    const { family_name, ...others } = mdlElements
    const builder = new IssuerSignedBuilder(mdlDocType, mdocContext)
      .addIssuerNamespace(mdlNamespace, { family_name })
      .addIssuerNamespace(mdlNamespace, new Map(Object.entries(others)))
      .addIssuerNamespace('org.iso.18013.5.1.US', { anything: undefined })
    const signed = new Date()

    await expect(
      builder.sign({
        signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
        certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
        algorithm: SignatureAlgorithm.ES256,
        digestAlgorithm: 'SHA-256',
        deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
        validityInfo: { signed, validFrom: signed, validUntil: new Date(signed.getTime() + 60_000) },
      })
    ).resolves.toBeInstanceOf(IssuerSigned)
  })

  test('the schema accepts the mDL of the Bundesdruckerei', () => {
    const elements = IssuerSigned.decode(issuerSignedBytes).getPrettyClaims(mdlNamespace)
    expect(zMdlElements.safeParse(elements).error).toBeUndefined()
  })
})

describe('issuing an EU PID (PID Rulebook 3.1)', () => {
  test.each<[string, Record<string, unknown>]>([
    ['only the required elements', {}],
    ['the optional elements', optionalPidElements],
    ['a place of birth as a Map', { place_of_birth: new Map([['country', 'NL']]) }],
    ['the full Unicode range, counted in characters', { family_name: '𠮷'.repeat(150) }],
  ])('accepts %s', async (_, elements) => {
    await expect(issue(pid, { [pid]: { ...pidElements, ...elements } })).resolves.toBeInstanceOf(IssuerSigned)
  })

  test.each<[string, Record<string, unknown>, string, Array<string | number>]>([
    ['an empty place of birth', { place_of_birth: {} }, 'invalid_value', ['place_of_birth']],
    ['a place of birth as text', { place_of_birth: 'Amsterdam' }, 'invalid_type', ['place_of_birth']],
    ['no nationality', { nationality: [] }, 'too_small', ['nationality']],
    ['a nationality as text', { nationality: 'NL' }, 'invalid_type', ['nationality']],
    ['a sex that is not defined', { sex: 7 }, 'invalid_value', ['sex']],
    ['a phone number without a +', { mobile_phone_number: '0123' }, 'invalid_format', ['mobile_phone_number']],
    ['an email address without a domain', { email_address: 'jan@' }, 'invalid_format', ['email_address']],
    ['a jurisdiction that is a country', { issuing_jurisdiction: 'NL' }, 'invalid_format', ['issuing_jurisdiction']],
    ['an attribute of a domestic namespace', { age_over_18: true }, 'unrecognized_keys', []],
  ])('rejects %s', async (_, elements, code, path) => {
    expect(await issuesOf(issue(pid, { [pid]: { ...pidElements, ...elements } }))).toEqual([{ code, path }])
  })

  test('rejects each missing required element', async () => {
    expect(await issuesOf(issue(pid, {}))).toEqual(
      Object.keys(pidElements).map((element) => ({ code: 'missing_value', path: [element] }))
    )
  })

  test('a presentation validates against the partial schema', () => {
    expect(zEudiPidElements.partial().safeParse({ family_name: 'Doe' }).success).toBe(true)
  })
})

describe('issuing another document type', () => {
  test('accepts any elements in a namespace without a schema', async () => {
    await expect(issue('org.example.doc', { 'org.example': { family_name: 1 } })).resolves.toBeInstanceOf(IssuerSigned)
  })

  test('can use some elements of a known namespace, which are validated', async () => {
    const photoId = 'org.iso.23220.photoid.1'
    await expect(issue(photoId, { [mdlNamespace]: { family_name: 'Doe' } })).resolves.toBeInstanceOf(IssuerSigned)
    expect(await issuesOf(issue(photoId, { [mdlNamespace]: { family_name: 1 } }))).toEqual([
      { code: 'invalid_type', path: ['family_name'] },
    ])
    expect(await issuesOf(issue(photoId, { [mdlNamespace]: { family_name: undefined } }))).toEqual([
      { code: 'missing_value', path: ['family_name'] },
    ])
  })
})

test('the elements of a known namespace are typed', () => {
  const issuer = new Issuer(mdlDocType, mdocContext)
  issuer.addIssuerNamespace(mdlNamespace, { family_name: 'Doe', age_over_18: true })
  // @ts-expect-error a birth date is a `DateOnly`
  issuer.addIssuerNamespace(mdlNamespace, { birth_date: '1990-01-01' })
  // @ts-expect-error not an element of the mDL
  issuer.addIssuerNamespace(mdlNamespace, { first_name: 'John' })
  issuer.addIssuerNamespace('org.example', { first_name: 'John' })
  issuer.addIssuerNamespace(mdlNamespace as string, { last_name: 'Doe' })

  expectTypeOf<MdlElements['sex']>().toEqualTypeOf<0 | 1 | 2 | 9 | undefined>()
  expectTypeOf<EudiPidElements['nationality']>().toEqualTypeOf<string[]>()
})
