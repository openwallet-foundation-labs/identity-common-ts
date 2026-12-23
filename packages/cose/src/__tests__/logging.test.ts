import { inspect } from 'node:util'
import { hex } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import { CborStructure, cborDecode, cborEncode, DataItem } from '../cbor'
import { CoseKey, Curve, KeyType, RegisteredCwtHeaderClaimKey, Sign1, SignatureAlgorithm } from '../cose'
import { TypedMap } from '../utils/typed-map'

const publicBytes = (length: number) => new Uint8Array(length).fill(0x11)
const privateBytes = new Uint8Array(32).fill(0xa7)

// The forms the private bytes may be logged in: hex, a list of numbers, or an indexed object
const privateForms = /a7a7|167/

const log = (value: unknown) => [inspect(value, { depth: null, maxArrayLength: null }), JSON.stringify(value)]

class Structure extends CborStructure {}

describe('logging', () => {
  const sign1 = Sign1.create({
    protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256]]),
    unprotectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.X5Chain, publicBytes(600)]]),
    payload: publicBytes(5000),
    signature: publicBytes(64),
  })

  test('a structure is logged with its class name and fields, and short byte strings', () => {
    expect(inspect(Sign1.decode(sign1.encode()))).toBe(`Sign1 {
  protectedHeaders: ProtectedHeaders { '1': -7 },
  unprotectedHeaders: UnprotectedHeaders { '33': 'Uint8Array(600) 1111111111111111…' },
  payload: 'Uint8Array(5000) 1111111111111111…',
  signature: 'Uint8Array(64) 1111111111111111…'
}`)
  })

  test('a structure is stringified with short byte strings', () => {
    expect(JSON.parse(JSON.stringify({ sign1 }))).toEqual({
      sign1: {
        protectedHeaders: { 1: -7 },
        unprotectedHeaders: { 33: 'Uint8Array(600) 1111111111111111…' },
        payload: 'Uint8Array(5000) 1111111111111111…',
        signature: 'Uint8Array(64) 1111111111111111…',
      },
    })
  })

  test('the depth of the logger is respected', () => {
    expect(inspect({ sign1 }, { depth: 0 })).toBe('{ sign1: Sign1 [Object] }')
  })

  test.each([
    [{ keyType: KeyType.Ec, curve: Curve['P-256'], x: publicBytes(32), y: publicBytes(32), d: privateBytes }, 'd'],
    [{ keyType: KeyType.Okp, curve: Curve.Ed25519, x: publicBytes(32), d: privateBytes }, 'd'],
    [{ keyType: KeyType.Oct, k: privateBytes }, 'k'],
    [
      {
        keyType: KeyType.Akp,
        algorithm: SignatureAlgorithm['ML-DSA-44'],
        pub: publicBytes(1312),
        priv: privateBytes,
      },
      'priv',
    ],
  ])('private key material is not logged: %#', (options, parameter) => {
    const key = CoseKey.create(options)

    expect(JSON.parse(JSON.stringify(key))).toMatchObject({ keyType: options.keyType, [parameter]: '[redacted]' })

    for (const value of [key, { nested: [key] }, key.decodedStructure, DataItem.fromBuffer(key.encode())]) {
      for (const output of log(value)) expect(output).not.toMatch(privateForms)
    }
  })

  test('the parameters of an unknown key type are not logged, as they may be private', () => {
    const key = CoseKey.fromEncodedStructure(
      new Map<unknown, unknown>([
        [1, 'unknown'],
        [-3, privateBytes],
      ]) as never
    )

    expect(inspect(key)).toBe("CoseKey { keyType: 'unknown' }")
    for (const output of log(key)) expect(output).not.toMatch(privateForms)
  })

  test('the byte strings of a typed map are logged with their length, also when they are nested', () => {
    const map = new TypedMap<Record<string, unknown>>([
      ['bytes', privateBytes],
      ['nested', new Map([['list', [privateBytes]]])],
    ])

    expect(JSON.parse(JSON.stringify(map))).toEqual({
      bytes: 'Uint8Array(32)',
      nested: { list: ['Uint8Array(32)'] },
    })
    for (const output of log(map)) expect(output).not.toMatch(privateForms)
  })

  test('a data item is logged with its length', () => {
    const dataItem = DataItem.fromBuffer(cborEncode(publicBytes(500)))

    expect(inspect(dataItem)).toBe('DataItem(503 bytes)')
    expect(JSON.stringify(dataItem)).toBe('"DataItem(503 bytes)"')
  })

  test('a large integer, an empty byte string and a byte string as key are logged', () => {
    const structure = new Structure(
      new Map<unknown, unknown>([
        ['large', 2n ** 63n],
        ['empty', new Uint8Array()],
        [publicBytes(500), 'value'],
      ])
    )

    expect(JSON.parse(JSON.stringify(structure))).toEqual({
      large: '9223372036854775808n',
      empty: 'Uint8Array(0)',
      'Uint8Array(500) 1111111111111111…': 'value',
    })
  })

  test('a value that contains itself is logged', () => {
    // 28([29(0), 29(0)]), see http://cbor.schmorp.de/value-sharing
    const structure = new Structure(cborDecode(hex.decode('d81c82d81d00d81d00')))

    expect(JSON.stringify(structure)).toBe('["[Repeated]","[Repeated]"]')
    expect(inspect(structure)).toBe("Structure [ '[Repeated]', '[Repeated]' ]")
  })
})
