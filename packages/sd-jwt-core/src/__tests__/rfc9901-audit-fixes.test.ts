import { hasher as digest, generateSalt } from '@owf/crypto'
import { describe, expect, test } from 'vitest'
import { unpackObj } from '../decode'
import { GeneralJson, Jwt, KbJwt, SdJwtInstance } from '../index'
import { selectDisclosures, transformPresentationFrame } from '../present'
import { Disclosure } from '../utils'
import { claimIssue, validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

describe('RFC 9901 audit fixes', () => {
  test('rejects malformed disclosure containers', () => {
    const objectDisclosure = Disclosure.fromArray(['salt', 'name', 'Alice'], {
      digest: 'object-digest',
      encoded: 'object-disclosure',
    })
    const arrayDisclosure = Disclosure.fromArray(['salt', 'Alice'], {
      digest: 'array-digest',
      encoded: 'array-disclosure',
    })

    expect(() => unpackObj({ _sd: 'object-digest' }, {})).toThrow(validationIssue(['_sd'], 'invalid_type'))
    expect(() => unpackObj({ items: [{ '...': 'array-digest', extra: true }] }, {})).toThrow(
      validationIssue(['items', 0], 'invalid_format', { format: 'array element digest' })
    )
    // RFC 9901 Section 7.1 step 3.c: a disclosure of the other kind is not valid where the digest is
    expect(() => unpackObj({ _sd: ['array-digest'] }, { 'array-digest': arrayDisclosure })).toThrow(
      validationIssue(['_sd'], 'invalid_format', { format: 'object property disclosure' })
    )
    expect(() => unpackObj({ items: [{ '...': 'object-digest' }] }, { 'object-digest': objectDisclosure })).toThrow(
      validationIssue(['items', 0], 'invalid_format', { format: 'array element disclosure' })
    )
  })

  test('rejects disclosed claim name collisions at the same object level', () => {
    const first = Disclosure.fromArray(['salt-1', 'name', 'Alice'], {
      digest: 'digest-1',
      encoded: 'disclosure-1',
    })
    const second = Disclosure.fromArray(['salt-2', 'name', 'Mallory'], {
      digest: 'digest-2',
      encoded: 'disclosure-2',
    })

    expect(() => unpackObj({ _sd: ['digest-1', 'digest-2'] }, { 'digest-1': first, 'digest-2': second })).toThrow(
      validationIssue(['name'], 'not_allowed')
    )
    expect(() => unpackObj({ name: 'Bob', _sd: ['digest-1'] }, { 'digest-1': first })).toThrow(
      validationIssue(['name'], 'not_allowed')
    )
  })

  test('validates JWT claims after disclosure processing', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const disclosure = new Disclosure(['salt', 'exp', 1])
    const disclosureDigest = await disclosure.digest({
      hasher: digest,
      alg: 'sha-256',
    })
    const jwt = await new Jwt({ header: {}, payload: { _sd: [disclosureDigest], _sd_alg: 'sha-256' } }).sign({
      signJws,
      signer,
    })

    await expect(
      sdjwt.validate(`${jwt}~${disclosure.encode()}~`, {
        currentDate: 1,
      })
    ).rejects.toEqual(claimIssue('exp', 'expired'))
  })

  test('rejects unsafe JWT algorithm and invalid validity claims', async () => {
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const { signJws, signer } = createTestKey()

    // `none` is rejected in any casing, when the JWT is decoded and when it is signed
    for (const alg of ['none', 'NONE', 'None']) {
      expect(() => Jwt.fromEncode(`${encode({ alg })}.${encode({ exp: 100 })}.c2lnbmF0dXJl`)).toThrow(
        validationIssue(['alg'], 'invalid_value')
      )
      await expect(
        new Jwt({ header: {}, payload: {} }).sign({ signJws, signer: { method: 'custom', alg } })
      ).rejects.toThrow(/alg value may not be 'none'/i)
    }

    expect(() => Jwt.fromEncode(`${encode({ alg: 'EdDSA' })}.${encode({ exp: '100' })}.c2lnbmF0dXJl`)).toThrow(
      claimIssue('exp', 'invalid_type')
    )

    await expect(
      new Jwt({ header: {}, payload: { exp: '100' } as unknown as { exp: number } }).sign({ signJws, signer })
    ).rejects.toEqual(claimIssue('exp', 'invalid_type'))
  })

  test('rejects a critical header parameter that is not understood', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const jwt = new Jwt({ header: { crit: ['ext'], ext: 1 }, payload: {} })
    await jwt.sign({ signJws, signer })

    await expect(jwt.verify({ verifyJws, signer })).rejects.toEqual(validationIssue(['crit', 0], 'unsupported_crit'))
    await expect(jwt.verify({ verifyJws, signer }, { understoodCriticalParameters: ['ext'] })).resolves.toBeDefined()
  })

  test('validates expected issuer audience', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const jwt = new Jwt({
      header: {},
      payload: { aud: 'verifier-a' },
    })
    await jwt.sign({ signJws, signer })

    await expect(jwt.verify({ verifyJws, signer }, { expectedAudience: 'verifier-b' })).rejects.toEqual(
      claimIssue('aud', 'claim_value_mismatch')
    )
  })

  test('validates key binding audience, age, and claim types', async () => {
    const { signJws, verifyJws, signer, publicJwk } = createTestKey()
    const cnf = { jwk: publicJwk }
    const kbJwt = new KbJwt({
      header: { typ: 'kb+jwt' },
      payload: { iat: 900, aud: 'verifier-a', nonce: 'nonce', sd_hash: 'hash' },
    })
    await kbJwt.sign({ signJws, signer })

    await expect(
      kbJwt.verifyKb({
        verifyJws,
        cnf,
        nonce: 'nonce',
        expectedAudience: 'verifier-b',
      })
    ).rejects.toEqual(validationIssue(['kbJwt', 'aud'], 'claim_value_mismatch'))

    const tooOld = kbJwt.verifyKb({
      verifyJws,
      cnf,
      nonce: 'nonce',
      now: new Date(1000 * 1000),
      maxAgeSeconds: 50,
    })
    await expect(tooOld).rejects.toMatchObject({ code: 'KEY_BINDING_JWT_TOO_OLD' })
    await expect(tooOld).rejects.toEqual(
      validationIssue(['kbJwt', 'iat'], 'expired', {
        expiredAt: new Date(950 * 1000),
        now: new Date(1000 * 1000),
        skewSeconds: 0,
        maxAgeSeconds: 50,
      })
    )

    // A string iat is refused before signing, and when decoded
    const invalidPayload = { iat: '900', aud: 'verifier-a', nonce: 'nonce', sd_hash: 'hash' }
    await expect(
      new KbJwt({
        header: { typ: 'kb+jwt' },
        payload: invalidPayload as unknown as { iat: number } & typeof invalidPayload,
      }).sign({
        signJws,
        signer,
      })
    ).rejects.toEqual(validationIssue(['kbJwt', 'iat'], 'invalid_type'))

    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
    expect(() =>
      KbJwt.fromKbEncode(`${encode({ typ: 'kb+jwt', alg: 'EdDSA' })}.${encode(invalidPayload)}.c2lnbmF0dXJl`)
    ).toThrow(validationIssue(['kbJwt', 'iat'], 'invalid_type'))
  })

  test('rejects insecure disclosure hash algorithms by default', () => {
    const { signJws, verifyJws } = createTestKey()

    expect(
      () =>
        new SdJwtInstance({
          signJws,
          signAlg: 'EdDSA',
          verifyJws,
          hasher: digest,
          saltGenerator: generateSalt,
          hashAlg: 'sha-256-32',
        })
    ).toThrow(validationIssue([], 'invalid_argument', { argument: 'hashAlg' }))
  })

  test('rejects duplicate salts during issuance', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: () => 'same-salt',
    })

    await expect(sdjwt.issue({ first: 'a', second: 'b' }, { _sd: ['first', 'second'] })).rejects.toEqual(
      validationIssue([], 'invalid_argument', { argument: 'saltGenerator' })
    )
  })

  test('rejects disclosures and kb_jwt outside the first General JSON header', () => {
    expect(() =>
      GeneralJson.fromSerialized({
        payload: 'payload',
        signatures: [
          { protected: 'header-1', signature: 'sig-1', header: {} },
          {
            protected: 'header-2',
            signature: 'sig-2',
            header: { disclosures: [] },
          },
        ],
      })
    ).toThrow(validationIssue(['signatures', 1, 'header', 'disclosures'], 'not_allowed'))
  })

  test('escapes presentation paths with literal dots in claim names', () => {
    expect(transformPresentationFrame({ 'a.b': true })).toEqual(['a~1b'])
    expect(transformPresentationFrame({ a: { b: true } })).toEqual(['a', 'a.b'])

    const selected = selectDisclosures(
      { _sd: ['top'], a: { _sd: ['nested'] } },
      [
        {
          digest: 'top',
          encoded: 'top-disclosure',
          salt: 'salt-1',
          key: 'a.b',
          value: 'top-level',
        },
        {
          digest: 'nested',
          encoded: 'nested-disclosure',
          salt: 'salt-2',
          key: 'b',
          value: 'nested',
        },
      ],
      { a: { b: true } }
    )

    expect(selected).toHaveLength(1)
    expect(selected[0].digest).toBe('nested')
  })
})
