import fs from 'node:fs'
import path from 'node:path'
import { hasher as digest, generateSalt } from '@owf/crypto'
import type { DisclosureFrame, PresentationFrame } from '@sd-jwt/core'
import { describe, expect, test } from 'vitest'
import { SdJwtVcInstance } from '../../index'
import { createTestKey } from '../helpers/keys'

const iss = 'ExampleIssuer'
const vct = 'ExampleCredentials'
const iat = Math.floor(Date.now() / 1000) // current time in seconds

describe('App', () => {
  test('Example', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtVcInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      hashAlg: 'sha-256',
      saltGenerator: generateSalt,
    })

    const claims = {
      firstname: 'John',
      lastname: 'Doe',
      ssn: '123-45-6789',
      id: '1234',
      data: {
        firstname: 'John',
        lastname: 'Doe',
        ssn: '123-45-6789',
        list: [{ r: '1' }, 'b', 'c'],
      },
      data2: {
        hi: 'bye',
      },
      iat,
      iss,
      vct,
    }
    const disclosureFrame: DisclosureFrame<typeof claims> = {
      _sd: ['firstname', 'id', 'data2'],
      data: {
        _sd: ['list'],
        _sd_decoy: 2,
        list: {
          _sd: [0, 2],
          _sd_decoy: 1,
          0: {
            _sd: ['r'],
          },
        },
      },
      data2: {
        _sd: ['hi'],
      },
    }

    const encodedSdjwt = await sdjwt.issue(claims, disclosureFrame)
    expect(encodedSdjwt).toBeDefined()
    const validated = await sdjwt.validate(encodedSdjwt)
    expect(validated).toBeDefined()

    const decoded = await sdjwt.decode(encodedSdjwt)
    const keys = await decoded.keys({ hasher: digest })
    expect(keys).toEqual([
      'data',
      'data.firstname',
      'data.lastname',
      'data.list',
      'data.list.0',
      'data.list.0.r',
      'data.list.1',
      'data.list.2',
      'data.ssn',
      'data2',
      'data2.hi',
      'firstname',
      'iat',
      'id',
      'iss',
      'lastname',
      'ssn',
      'vct',
    ])
    const payloads = await decoded.getClaims({ hasher: digest })
    expect(payloads).toEqual(claims)
    const presentableKeys = await decoded.presentableKeys({ hasher: digest })
    expect(presentableKeys).toEqual([
      'data.list',
      'data.list.0',
      'data.list.0.r',
      'data.list.2',
      'data2',
      'data2.hi',
      'firstname',
      'id',
    ])

    const presentationFrame = {
      firstname: true,
      id: true,
    }
    const presentedSdJwt = await sdjwt.present<typeof claims>(encodedSdjwt, presentationFrame)
    expect(presentedSdJwt).toBeDefined()

    const presentationClaims = await sdjwt.getClaims(presentedSdJwt)
    expect(presentationClaims).toBeDefined()
    expect(presentationClaims).toEqual({
      lastname: 'Doe',
      ssn: '123-45-6789',
      data: { firstname: 'John', lastname: 'Doe', ssn: '123-45-6789' },
      id: '1234',
      firstname: 'John',
      iat,
      iss,
      vct,
    })

    const requiredClaimKeys = ['firstname', 'id', 'data.ssn']
    const verified = await sdjwt.verify(encodedSdjwt, {
      requiredClaimKeys,
    })
    expect(verified).toBeDefined()
  })

  test('From JSON (complex)', async () => {
    await JSONtest('./complex.json')
  })

  test('From JSON (array_data_types)', async () => {
    await JSONtest('./array_data_types.json')
  })

  test('From JSON (array_full_sd)', async () => {
    await JSONtest('./array_full_sd.json')
  })

  test('From JSON (array_in_sd)', async () => {
    await JSONtest('./array_in_sd.json')
  })

  test('From JSON (array_recursive_sd_some_disclosed)', async () => {
    await JSONtest('./array_recursive_sd_some_disclosed.json')
  })

  test('From JSON (header_mod)', async () => {
    await JSONtest('./header_mod.json')
  })

  test('From JSON (json_serialization)', async () => {
    await JSONtest('./json_serialization.json')
  })

  test('From JSON (key_binding)', async () => {
    await JSONtest('./key_binding.json')
  })

  test('From JSON (no_sd)', async () => {
    await JSONtest('./no_sd.json')
  })

  test('From JSON (object_data_types)', async () => {
    await JSONtest('./object_data_types.json')
  })

  test('From JSON (recursions)', async () => {
    await JSONtest('./recursions.json')
  })

  test('From JSON (array_recursive_sd)', async () => {
    await JSONtest('./array_recursive_sd.json')
  })

  test('From JSON (array_of_scalars)', async () => {
    await JSONtest('./array_of_scalars.json')
  })

  test('From JSON (array_of_objects)', async () => {
    await JSONtest('./array_of_objects.json')
  })

  test('From JSON (array_of_nulls)', async () => {
    await JSONtest('./array_of_nulls.json')
  })

  test('From JSON (array_nested_in_plain)', async () => {
    await JSONtest('./array_nested_in_plain.json')
  })
})

async function JSONtest(filename: string) {
  const test = loadTestJsonFile(filename)
  const { signJws, verifyJws, publicJwk } = createTestKey()
  const sdjwt = new SdJwtVcInstance({
    signJws,
    signAlg: 'EdDSA',
    verifyJws,
    hasher: digest,
    hashAlg: 'sha-256',
    saltGenerator: generateSalt,
  })

  const payload = { iss, vct, iat, ...test.claims }
  const encodedSdjwt = await sdjwt.issue(payload, test.disclosureFrame)

  expect(encodedSdjwt).toBeDefined()

  const validated = await sdjwt.validate(encodedSdjwt)

  expect(validated).toBeDefined()
  const { signer: validatedSigner, ...validatedRest } = validated
  expect(validatedRest).toStrictEqual({
    header: { alg: 'EdDSA', typ: 'dc+sd-jwt' },
    payload,
  })
  expect(validatedSigner).toEqual({ method: 'custom', alg: 'EdDSA', publicJwk })

  const presentedSdJwt = await sdjwt.present(encodedSdjwt, test.presentationFrames)

  expect(presentedSdJwt).toBeDefined()

  const presentationClaims = await sdjwt.getClaims(presentedSdJwt)

  expect(presentationClaims).toEqual({
    ...test.presentedClaims,
    iat,
    iss,
    vct,
  })

  const verified = await sdjwt.verify(encodedSdjwt, {
    requiredClaimKeys: test.requiredClaimKeys,
  })

  expect(verified).toBeDefined()
  const { signer: verifiedSigner, ...verifiedRest } = verified
  expect(verifiedRest).toStrictEqual({
    header: { alg: 'EdDSA', typ: 'dc+sd-jwt' },
    payload,
  })
  expect(verifiedSigner).toEqual({ method: 'custom', alg: 'EdDSA', publicJwk })
}

type TestJson = {
  claims: object
  // biome-ignore lint/complexity/noBannedTypes: we want an empty object in this case
  disclosureFrame: DisclosureFrame<{}>
  // biome-ignore lint/complexity/noBannedTypes: we want an empty object in this case
  presentationFrames: PresentationFrame<{}>
  presentedClaims: object
  requiredClaimKeys: string[]
}

function loadTestJsonFile(filename: string) {
  const filepath = path.join(__dirname, filename)
  const fileContents = fs.readFileSync(filepath, 'utf8')
  return JSON.parse(fileContents) as TestJson
}
