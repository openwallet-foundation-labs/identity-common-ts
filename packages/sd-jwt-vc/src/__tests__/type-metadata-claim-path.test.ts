import { generateSalt, hasher } from '@owf/crypto'
import type { DisclosureFrame } from '@sd-jwt/core'
import { describe, expect, test } from 'vitest'
import {
  type ClaimPath,
  SdJwtVcInstance,
  type TypeMetadataFormat,
  verifyClaimsAgainstTypeMetadata,
  zClaimPath,
  zTypeMetadataFormat,
} from '..'

const vct = 'https://betelgeuse.example.com/education_credential/v42'

// SD-JWT VC draft -28 Section 5.6.1.1, Figure 19
const credential = {
  vct,
  name: 'Arthur Dent',
  address: { street_address: '42 Market Street', city: 'Milliways', postal_code: '12345' },
  degrees: [
    { type: 'Bachelor of Science', university: 'University of Betelgeuse' },
    { type: 'Master of Science', university: 'University of Betelgeuse' },
  ],
  nationalities: ['British', 'Betelgeusian'],
}

const sdJwtVc = new SdJwtVcInstance({
  signer: async () => 'c2lnbmF0dXJl',
  verifier: async () => true,
  hasher,
  saltGenerator: generateSalt,
  signAlg: 'EdDSA',
})

const metadata = (claims: TypeMetadataFormat['claims']): TypeMetadataFormat => ({ vct, claims })

const noIssues = {
  extraClaims: [],
  missingMandatoryClaims: [],
  undisclosedMandatoryClaims: [],
  invalidNonSelectivelyDisclosableClaims: [],
  invalidSelectivelyDisclosableClaims: [],
}

const verifyPlain = (claims: TypeMetadataFormat['claims'], payload: Record<string, unknown> = credential) =>
  verifyClaimsAgainstTypeMetadata(metadata(claims), payload, {})

const issue = (frame: DisclosureFrame<typeof credential>) => sdJwtVc.issue(credential, frame)

describe('claim path (SD-JWT VC draft -28 Section 5.6.1)', () => {
  test.each<{ path: ClaimPath }>([
    { path: ['name'] },
    { path: ['address'] },
    { path: ['address', 'street_address'] },
    { path: ['degrees', null, 'type'] },
    { path: ['degrees', 0, 'type'] },
    { path: ['nationalities', 1] },
  ])('accepts $path', ({ path }) => {
    expect(zClaimPath.parse(path)).toEqual(path)
    expect(zTypeMetadataFormat.parse({ vct, claims: [{ path }] }).claims).toEqual([{ path }])
  })

  test.each([
    { path: [] },
    { path: ['nationalities', -1] },
    { path: ['nationalities', 0.5] },
    { path: ['nationalities', Number.NaN] },
    { path: ['nationalities', Number.POSITIVE_INFINITY] },
    { path: ['nationalities', 2 ** 53] },
    { path: ['nationalities', true] },
    { path: ['nationalities', ['0']] },
    { path: ['nationalities', { index: 0 }] },
    { path: 'name' },
    { path: undefined },
  ])('rejects $path', ({ path }) => {
    expect(zClaimPath.safeParse(path).success).toBe(false)
    expect(zTypeMetadataFormat.safeParse({ vct, claims: [{ path }] }).success).toBe(false)
  })
})

describe('text direction (SD-JWT VC draft -28 Sections 5.5 and 5.6.2)', () => {
  const parse = (dir: unknown) =>
    zTypeMetadataFormat.parse({
      vct,
      display: [{ locale: 'ar', name: 'Name', dir }],
      claims: [{ path: ['name'], display: [{ locale: 'ar', label: 'Label', dir }] }],
    })

  test.each(['ltr', 'rtl', 'auto'] as const)('keeps %s', (dir) => {
    const parsed = parse(dir)
    const dirs: Array<'ltr' | 'rtl' | 'auto' | undefined> = [
      parsed.display?.[0].dir,
      parsed.claims?.[0].display?.[0].dir,
    ]
    expect(dirs).toEqual([dir, dir])
  })

  // Section 5.6: a display that does not conform does not make the processing of the claim metadata fail
  test.each(['RTL', '', 1, null])('drops the invalid value %j and keeps the type metadata', (dir) => {
    const parsed = parse(dir)
    expect(parsed.display?.[0]).toMatchObject({ name: 'Name' })
    expect(parsed.display?.[0].dir).toBeUndefined()
    expect(parsed.claims?.[0].display?.[0].dir).toBeUndefined()
  })

  test('does not add dir when it is absent', () => {
    const parsed = zTypeMetadataFormat.parse({ vct, display: [{ locale: 'en', name: 'Name' }] })
    expect(Object.keys(parsed.display?.[0] ?? {})).not.toContain('dir')
  })
})

describe('type metadata verification with array indices (SD-JWT VC draft -28 Section 5.6)', () => {
  test('selects the element at the index', () => {
    expect(
      verifyPlain([
        { path: ['name'], mandatory: true },
        { path: ['address'], mandatory: true },
        { path: ['degrees', 0], mandatory: true },
        { path: ['degrees', 1, 'type'], mandatory: true },
        { path: ['degrees', 1, 'university'], mandatory: true },
        { path: ['nationalities', 0], mandatory: true },
        { path: ['nationalities', 1], mandatory: true },
      ])
    ).toEqual(noIssues)
  })

  test('reports a mandatory claim at an index that does not exist as missing', () => {
    const { missingMandatoryClaims, undisclosedMandatoryClaims } = verifyPlain([
      { path: ['nationalities', 2], mandatory: true },
      { path: ['degrees', 2, 'type'], mandatory: true },
      { path: ['degrees', 0, 'grade'], mandatory: true },
    ])
    expect(missingMandatoryClaims).toEqual([
      ['nationalities', 2],
      ['degrees', 2, 'type'],
      ['degrees', 0, 'grade'],
    ])
    expect(undisclosedMandatoryClaims).toEqual([])
  })

  test('an index only selects elements of an array, and a string only keys of an object', () => {
    const paths: ClaimPath[] = [
      ['object', 0],
      ['string', 0],
      ['array', '0'],
      ['array', 'length'],
      ['array', -1],
      ['array', 0.5],
      ['object', 'constructor'],
      ['object', '__proto__'],
    ]
    const payload = { vct, object: { '0': 'a' }, string: 'abc', array: ['a'] }
    const result = verifyPlain(
      paths.map((path) => ({ path, mandatory: true, sd: 'always' })),
      payload
    )
    expect(result.missingMandatoryClaims).toEqual(paths)
    expect(result.invalidNonSelectivelyDisclosableClaims).toEqual([])
  })

  test('does not take an inherited property for the disclosure of a digest', () => {
    const payload = { vct, array: [{ '...': 'constructor' }], object: { _sd: ['constructor'] } }
    const result = verifyPlain(
      [
        { path: ['array', 0], mandatory: true },
        { path: ['object', 'key'], mandatory: true },
      ],
      payload
    )
    expect(result).toEqual({
      ...noIssues,
      undisclosedMandatoryClaims: [
        ['array', 0],
        ['object', 'key'],
      ],
    })
  })

  test('reports the undeclared elements and claims next to a declared index', () => {
    const { extraClaims } = verifyPlain([
      { path: ['name'] },
      { path: ['address'] },
      { path: ['degrees', null] },
      { path: ['degrees', 0, 'type'] },
      { path: ['nationalities', 0] },
    ])
    // The second degree is covered by ["degrees", null], which has no declared children there
    expect(extraClaims).toEqual([
      ['degrees', 0, 'university'],
      ['nationalities', null],
    ])
  })

  test('reports the undeclared elements of an array once, with only the claims that the metadata names by index', () => {
    const element = { a: 1, b: { c: 1 } }
    const { extraClaims } = verifyPlain([{ path: ['array', 1, 'a'] }], { vct, array: [element, element, element] })
    expect(extraClaims).toEqual([
      ['array', null],
      ['array', 1, 'b'],
    ])
  })

  test('checks sd for the element at the index only', async () => {
    const compact = await issue({ nationalities: { _sd: [1] } })
    const check = (index: number, sd: 'always' | 'never') =>
      sdJwtVc.verifyTypeMetadata(compact, metadata([{ path: ['nationalities', index], sd }]))

    expect((await check(0, 'always')).invalidNonSelectivelyDisclosableClaims).toEqual([['nationalities', 0]])
    expect((await check(1, 'always')).invalidNonSelectivelyDisclosableClaims).toEqual([])
    expect((await check(0, 'never')).invalidSelectivelyDisclosableClaims).toEqual([])
    expect((await check(1, 'never')).invalidSelectivelyDisclosableClaims).toEqual([['nationalities', 1]])
  })

  test('counts the elements that are not disclosed', async () => {
    const compact = await issue({ nationalities: { _sd: [0, 1] }, degrees: { _sd: [0] } })
    const presentation = await sdJwtVc.present<typeof credential>(compact, { nationalities: { 1: true } })
    const result = await sdJwtVc.verifyTypeMetadata(
      presentation,
      metadata([
        { path: ['name'] },
        { path: ['address'] },
        { path: ['nationalities', 0], mandatory: true, sd: 'always' },
        { path: ['nationalities', 1], mandatory: true, sd: 'always' },
        { path: ['nationalities', 2], mandatory: true },
        { path: ['degrees', 0, 'type'], mandatory: true },
        { path: ['degrees', 1, 'type'], mandatory: true, sd: 'never' },
        { path: ['degrees', 1, 'university'] },
      ])
    )
    expect(result).toEqual({
      ...noIssues,
      missingMandatoryClaims: [['nationalities', 2]],
      undisclosedMandatoryClaims: [
        ['nationalities', 0],
        ['degrees', 0, 'type'],
      ],
    })
  })

  test('an element that is not disclosed is selectively disclosable', async () => {
    const compact = await issue({ nationalities: { _sd: [0] } })
    const presentation = await sdJwtVc.present<typeof credential>(compact, {})

    for (const path of [
      ['nationalities', 0],
      ['nationalities', null],
    ]) {
      const result = await sdJwtVc.verifyTypeMetadata(presentation, metadata([{ path, sd: 'never' }]))
      expect(result.invalidSelectivelyDisclosableClaims).toEqual([path])
    }
  })

  test('uses the sd of every path that selects a claim to tell a missing from an undisclosed one', async () => {
    const compact = await issue({ degrees: { 0: { _sd: ['type', 'university'] } } })
    const presentation = await sdJwtVc.present<typeof credential>(compact, {})
    const result = await sdJwtVc.verifyTypeMetadata(
      presentation,
      metadata([
        { path: ['degrees', null, 'type'], sd: 'never' },
        { path: ['degrees', 0, 'type'], mandatory: true },
        { path: ['degrees', 0, 'university'], mandatory: true },
      ])
    )
    expect(result.missingMandatoryClaims).toEqual([['degrees', 0, 'type']])
    expect(result.undisclosedMandatoryClaims).toEqual([['degrees', 0, 'university']])
  })
})

describe('aka_vcts (SD-JWT VC draft -28 Section 2.2.2.2)', () => {
  // Figure 4
  const payload = { vct: 'urn:example:eudi:pid:aendgard:1', aka_vcts: ['urn:example:eudi:pid'] }

  test('is a registered claim, not an extra one', () => {
    expect(verifyClaimsAgainstTypeMetadata({ vct: payload.vct, claims: [] }, payload, {}).extraClaims).toEqual([])
  })

  test('follows the claim metadata when that describes it', () => {
    const { invalidNonSelectivelyDisclosableClaims } = verifyClaimsAgainstTypeMetadata(
      { vct: payload.vct, claims: [{ path: ['aka_vcts'], sd: 'always' }] },
      payload,
      {}
    )
    expect(invalidNonSelectivelyDisclosableClaims).toEqual([['aka_vcts']])
  })

  test('cannot be issued as a selectively disclosable claim', async () => {
    const frame = { _sd: ['aka_vcts'] } as DisclosureFrame<typeof payload>
    await expect(sdJwtVc.issue(payload, frame)).rejects.toThrow('Cannot disclose protected field')
  })
})
