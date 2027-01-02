import {
  CoseKey,
  Cwt,
  CwtPayload,
  cborEncode,
  KeyType,
  RegisteredCwtClaimKey,
  RegisteredCwtHeaderClaimKey,
  Sign1,
  SignatureAlgorithm,
} from '@owf/cose'
import { hex } from '@owf/identity-common'
import { Tag } from 'cbor-x'
import { deflate } from 'pako'
import { expect, suite, test } from 'vitest'
import { StatusListCbor } from '../../cbor/status-list-cbor'
import { StatusListCwt } from '../../cbor/status-list-cwt'
import { StatusListCwtProtectedHeaders } from '../../cbor/status-list-cwt-headers'
import { StatusListCwtClaimKey, StatusListCwtPayload } from '../../cbor/status-list-cwt-payload'
import { StatusList } from '../../status-list'
import { StatusListMediaTypes, StatusType } from '../../types'
import { coseFailure, mac0Context, macKey, sign1Context, signKey } from '../context'

suite('StatusListCwt', () => {
  suite('constructor', () => {
    test('should create with payload as StatusListCwtPayload', () => {
      const payload = StatusListCwtPayload.create({
        subject: 'did:test',
        statusList: new StatusList([0, 1, 0, 0], 4),
      })
      const cwt = new StatusListCwt({ payload })
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })

    test('should create with payload as CreateStatusListCwtPayloadOptions', () => {
      const cwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
      })
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })

    test('should set Typ header to STATUS_LIST_CWT by default', () => {
      const cwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
      })
      expect(cwt.typ).toBe('application/statuslist+cwt')
    })

    test('should allow custom protected headers', () => {
      const protectedHeaders = new Map<number, unknown>([[1, 123]])
      const cwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
        protectedHeaders,
      })
      expect(cwt.protectedHeaders?.headers.get(1)).toBe(123)
      expect(cwt.typ).toBe('application/statuslist+cwt')
    })

    test('should allow custom unprotected headers', () => {
      const unprotectedHeaders = new Map<number, unknown>([[10, 'test']])
      const cwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
        unprotectedHeaders,
      })
      expect(cwt.unprotectedHeaders?.headers.get(10)).toBe('test')
    })

    test('should reject a protected Typ header that is not the status list media type', () => {
      expect(
        () =>
          new StatusListCwt({
            payload: {
              subject: 'did:test',
              statusList: new StatusList([0, 1, 0], 1),
            },
            protectedHeaders: new Map<number, unknown>([
              [RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListJwt],
            ]),
          })
      ).toThrow(/StatusListCwtProtectedHeaders/)
    })

    test('should validate the Typ header when the headers are built with create', () => {
      // `create` is inherited from ProtectedHeaders, so it has to construct the class it was called
      // on — a base ProtectedHeaders would carry no `typ` requirement at all
      const headers = StatusListCwtProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListCwt],
        ]),
      })

      expect(headers).toBeInstanceOf(StatusListCwtProtectedHeaders)
      expect(headers.headers.get(RegisteredCwtHeaderClaimKey.Typ)).toBe(StatusListMediaTypes.StatusListCwt)

      expect(() => StatusListCwtProtectedHeaders.create({ protectedHeaders: new Map() })).toThrow(
        /StatusListCwtProtectedHeaders/
      )
      expect(() =>
        StatusListCwtProtectedHeaders.create({
          protectedHeaders: new Map<number, unknown>([
            [RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListJwt],
          ]),
        })
      ).toThrow(/StatusListCwtProtectedHeaders/)
    })

    test('should not let an unprotected Typ header stand in for the protected one', () => {
      // RFC 9596 forbids `typ` in the unprotected headers, and `Cwt.typ` ignores it, so an
      // unprotected copy must not satisfy the requirement. The protected one is defaulted instead.
      const cwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
        unprotectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListJwt],
        ]),
      })

      expect(cwt.typ).toBe(StatusListMediaTypes.StatusListCwt)
      expect(cwt.protectedHeaders.headers.get(RegisteredCwtHeaderClaimKey.Typ)).toBe(StatusListMediaTypes.StatusListCwt)
    })
  })

  suite('createFromStatusListAndSubject', () => {
    test('should create with StatusList instance', () => {
      const statusList = new StatusList([0, 1, 0], 1)
      const cwt = StatusListCwt.createFromStatusListAndSubject(statusList, 'did:test')
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })

    test('should create with CborStatusList instance', () => {
      const cborStatusList = StatusListCbor.create({ bits: 1, list: [0, 1, 0] })
      const cwt = StatusListCwt.createFromStatusListAndSubject(cborStatusList, 'did:test')
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })

    test('should create with plain object', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1, aggregationUri: 'https://example.com' },
        'did:test'
      )
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })

    test('should create with aggregationUri', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1, aggregationUri: 'https://example.com/list' },
        'did:test'
      )
      expect(cwt).toBeInstanceOf(StatusListCwt)
    })
  })

  suite('setStatusList', () => {
    test('should update status list with StatusList instance', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject({ statusList: [0, 0, 0], bitsPerStatus: 1 }, 'did:test')
      const newStatusList = new StatusList([1, 1, 1], 1)
      cwt.setStatusList(newStatusList)
      // Get the first 3 statuses (compression may add padding)
      const result = cwt.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([1, 1, 1])
    })

    test('should update status list with CborStatusList instance', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject({ statusList: [0, 0, 0], bitsPerStatus: 1 }, 'did:test')
      const newCborStatusList = StatusListCbor.create({ bits: 1, list: [1, 1, 1] })
      cwt.setStatusList(newCborStatusList)
      // Get the first 3 statuses (compression may add padding)
      const result = cwt.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([1, 1, 1])
    })
  })

  suite('updateStatusList', () => {
    test('should update status at specific index', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject({ statusList: [0, 0, 0], bitsPerStatus: 1 }, 'did:test')
      cwt.updateStatusList(1, 1)
      expect(cwt.payload.statusList.getStatus(1)).toBe(1)
    })

    test('should throw error for out of bounds index', () => {
      const cwt = StatusListCwt.createFromStatusListAndSubject({ statusList: [0, 0, 0], bitsPerStatus: 1 }, 'did:test')
      expect(() => cwt.updateStatusList(10, 1)).toThrow('Index out of bounds')
    })
  })

  suite('encode/decode with sign1', () => {
    test('encode/decode with sign1', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 8 },
        'did:you'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload).toMatchObject(statusListCwt.payload)
    })

    test('encode/decode with different status values', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [StatusType.Valid, StatusType.Invalid, StatusType.Suspended], bitsPerStatus: 2 },
        'did:you'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = decodedStatusListCwt.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([StatusType.Valid, StatusType.Invalid, StatusType.Suspended])
    })

    test('encode/decode with bitsPerStatus=4', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 2, 3, 4], bitsPerStatus: 4 },
        'did:you'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = decodedStatusListCwt.payload.statusList.statusList.slice(0, 5)
      expect(result).toEqual([0, 1, 2, 3, 4])
    })

    test('encode/decode with bitsPerStatus=8', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 10, 20, 255], bitsPerStatus: 8 },
        'did:you'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = decodedStatusListCwt.payload.statusList.statusList.slice(0, 4)
      expect(result).toEqual([0, 10, 20, 255])
    })

    test('encode/decode with aggregationUri', async () => {
      const aggregationUri = 'https://example.com/status-list'
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1, aggregationUri },
        'did:you'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload.statusList.aggregationUri).toStrictEqual(aggregationUri)
    })

    test('encode/decode with custom issuedAt', async () => {
      const issuedAt = new Date(Math.floor(Date.now() / 1000) * 1000)
      const statusListCwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
          issuedAt,
        },
      })

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const decodedIssuedAt = decodedStatusListCwt.payload.issuedAt
      expect(decodedIssuedAt).toStrictEqual(issuedAt)
    })

    test('encode/decode with expirationTime', async () => {
      const expirationTime = new Date(Math.floor(Date.now() / 1000) * 1000)
      const statusListCwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
          expirationTime,
        },
      })

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const decodedExpirationTime = decodedStatusListCwt.payload.expirationTime
      expect(decodedExpirationTime).toStrictEqual(expirationTime)
    })

    test('encode/decode with timeToLive', async () => {
      const timeToLive = 3600
      const statusListCwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
          timeToLive,
        },
      })

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload.timeToLive).toBe(timeToLive)
    })
  })

  suite('encode/decode with mac0', () => {
    test('encode/decode with mac0', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 8 },
        'did:you'
      )

      const token = await statusListCwt.authenticateAndEncode({ key: macKey }, mac0Context)

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload).toMatchObject(statusListCwt.payload)
    })

    test('encode/decode with mac0 and custom headers', async () => {
      const protectedHeaders = new Map<number, unknown>([[1, 123]])
      const unprotectedHeaders = new Map<number, unknown>([[10, 'test']])
      const statusListCwt = new StatusListCwt({
        payload: {
          subject: 'did:test',
          statusList: new StatusList([0, 1, 0], 1),
        },
        protectedHeaders,
        unprotectedHeaders,
      })

      const token = await statusListCwt.authenticateAndEncode({ key: macKey }, mac0Context)

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.protectedHeaders?.headers.get(1)).toBe(123)
      expect(decodedStatusListCwt.unprotectedHeaders?.headers.get(10)).toBe('test')
    })
  })

  suite('fromToken', () => {
    test('should decode sign1 token correctly', async () => {
      const original = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [1, 0, 1], bitsPerStatus: 1 },
        'did:issuer'
      )
      const token = await original.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decoded = StatusListCwt.fromToken(token)
      const result = decoded.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([1, 0, 1])
      expect(decoded.payload.subject).toBe('did:issuer') // Subject
    })

    test('should decode mac0 token correctly', async () => {
      const original = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [1, 0, 1], bitsPerStatus: 1 },
        'did:issuer'
      )
      const token = await original.authenticateAndEncode({ key: macKey }, mac0Context)

      const decoded = StatusListCwt.fromToken(token)
      const result = decoded.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([1, 0, 1])
      expect(decoded.payload.subject).toBe('did:issuer')
    })

    test('should preserve Typ header after round-trip', async () => {
      const original = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 1 },
        'did:test'
      )
      const token = await original.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decoded = StatusListCwt.fromToken(token)
      expect(decoded.typ).toBe('application/statuslist+cwt')
    })

    test('should decode the example of RFC 10100 § 5.2', () => {
      const token = hex.decode(
        'd2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b637774a1044231325850a502782168' +
          '747470733a2f2f6578616d706c652e636f6d2f7374617475736c697374732f31061a648c5bea041a8898dfea19fffe19' +
          'a8c019fffda2646269747301636c73744a78dadbb918000217015d584093fa4d01032b18c35e2fe1101b77fd6cc94400' +
          '22caa4694450c4e4e9feab4e99d1fa6d9772ce2bf3a12e0323ded7c982c5e101a5e67f0cbc1e2b6f57ce99c279'
      )

      const { typ, payload } = StatusListCwt.fromToken(token)
      expect(typ).toBe('application/statuslist+cwt')
      expect(payload.subject).toBe('https://example.com/statuslists/1')
      expect(payload.timeToLive).toBe(43200)
      expect(payload.statusList.statusList).toEqual([1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1])
    })

    // RFC 10100 § 5.2: the media type "or the registered CoAP Content-Format ID", which § 14.8 registers as 279
    test('should accept the CoAP Content-Format ID as Typ header, and no other', async () => {
      const tokenWithTyp = (typ: number) =>
        Cwt.create({
          payload: StatusListCwtPayload.create({ subject: 'did:test', statusList: new StatusList([0, 1], 1) }),
          protectedHeaders: new Map<number, unknown>([
            [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
            [RegisteredCwtHeaderClaimKey.Typ, typ],
          ]),
        }).signAndEncode({ signingKey: signKey, algorithm: SignatureAlgorithm.ES256 }, sign1Context)

      const decoded = StatusListCwt.fromToken(await tokenWithTyp(279))
      expect(decoded.typ).toBe(279)
      await expect(
        decoded.verify({ key: signKey, uri: 'did:test', idx: 0 }, { sign1: sign1Context })
      ).resolves.not.toThrow()

      const other = await tokenWithTyp(61)
      expect(() => StatusListCwt.fromToken(other)).toThrow(coseFailure('invalid_value', [16]))
    })

    test('should reject a token whose protected Typ header says it is something else', async () => {
      // A well formed CWT carrying a status list claims set, but announcing a different media type.
      // Built through the base Cwt so the status list header structure does not default `typ`.
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 1 },
        'did:test'
      )
      const token = await Cwt.create({
        payload: statusListCwt.payload,
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
          [RegisteredCwtHeaderClaimKey.Typ, 'application/example+cwt'],
        ]),
      }).signAndEncode({ signingKey: signKey, algorithm: SignatureAlgorithm.ES256 }, sign1Context)

      // The base Cwt has no opinion on `typ`, a status list CWT does
      expect(() => Cwt.fromToken(token, { payload: CwtPayload })).not.toThrow()
      expect(() => StatusListCwt.fromToken(token)).toThrow(coseFailure('invalid_value', [16]))
      expect(() => StatusListCwt.fromToken(token)).toThrow(/application\/statuslist\+cwt/)
    })
  })

  suite('fromToken with malformed input', () => {
    test('should report that the token is not valid cbor', () => {
      // Trailing bytes after a complete cbor value, e.g. a wrongly encoded or truncated token
      const token = new Uint8Array([0x0f, 0x74, 0xa1])

      expect(() => StatusListCwt.fromToken(token)).toThrow(coseFailure('invalid_format'))
    })

    test.each([
      ['a cbor number', cborEncode(15), /decoded the number value '15'/],
      ['a cbor text string', cborEncode('hello'), /decoded the text string 'hello'/],
      ['a cbor map', cborEncode(new Map([['a', 1]])), /decoded an untagged map with 1 entry/],
      [
        'an untagged sign1 array',
        cborEncode([new Uint8Array([0xa0]), new Map(), new Uint8Array([1, 2]), new Uint8Array([3, 4])]),
        /decoded an untagged array with 4 elements/,
      ],
    ])('should report that %s is not a cose token, rather than a missing payload', (_name, token, expected) => {
      expect(() => StatusListCwt.fromToken(token)).toThrow(coseFailure('invalid_format'))
      expect(() => StatusListCwt.fromToken(token)).toThrow(expected)
      // The old behaviour blamed a detached payload for any non-cose input
      expect(() => StatusListCwt.fromToken(token)).not.toThrow(/detached payload/)
    })

    test('should report which claims are wrong when the payload is not a status list payload', async () => {
      const cwt = new StatusListCwt({
        payload: { subject: 'did:test', statusList: new StatusList([0, 1, 0], 1) },
      })
      const token = await cwt.signAndEncode({ signingKey: signKey, algorithm: SignatureAlgorithm.ES256 }, sign1Context)

      // Rebuild the same sign1 over a payload that is valid cbor but not a status list payload
      const [protectedHeaders, unprotectedHeaders, , signature] = Sign1.decode(token).encodedStructure
      const notAPayload = cborEncode(new Map([[1, 'not-a-status-list']]))
      const retagged = cborEncode(new Tag([protectedHeaders, unprotectedHeaders, notAPayload, signature], Sign1.tag))

      // The status list is decoded by a structure of its own, whose issues do not have the claim key in their path
      expect(() => StatusListCwt.fromToken(retagged)).toThrow(coseFailure('missing_value', ['payload']))
    })

    test('should still report a genuinely detached payload', async () => {
      const cwt = new StatusListCwt({
        payload: { subject: 'did:test', statusList: new StatusList([0, 1, 0], 1) },
      })
      const token = await cwt.signAndEncode({ signingKey: signKey, algorithm: SignatureAlgorithm.ES256 }, sign1Context)

      // Rebuild the same sign1 with a null (detached) payload
      const [protectedHeaders, unprotectedHeaders, , signature] = Sign1.decode(token).encodedStructure
      const detached = cborEncode(new Tag([protectedHeaders, unprotectedHeaders, null, signature], Sign1.tag))

      expect(() => StatusListCwt.fromToken(detached)).toThrow(coseFailure('unsupported', ['payload']))
    })
  })

  suite('large status lists', () => {
    test('encode/decode with large status list (100 entries)', async () => {
      const statusList = Array(100)
        .fill(0)
        .map((_, i) => i % 2)
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject({ statusList, bitsPerStatus: 1 }, 'did:you')

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload.statusList.statusList.slice(0, 100)).toEqual(statusList)
    })

    test('encode/decode with large status list (1000 entries)', async () => {
      const statusList = Array(1000).fill(StatusType.Valid)
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject({ statusList, bitsPerStatus: 2 }, 'did:you')

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload.statusList.statusList.length).toBeGreaterThanOrEqual(1000)
      expect(decodedStatusListCwt.payload.statusList.statusList[0]).toBe(StatusType.Valid)
    })
  })

  suite('status modification after encoding', () => {
    test('should modify status and re-encode correctly', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 1 },
        'did:you'
      )

      // Modify status before encoding
      statusListCwt.updateStatusList(1, 1)

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(decodedStatusListCwt.payload.statusList.getStatus(1)).toBe(1)
    })

    test('should replace entire status list and re-encode correctly', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 0, 0], bitsPerStatus: 1 },
        'did:you'
      )

      // Replace entire status list
      statusListCwt.setStatusList(new StatusList([1, 1, 1], 1))

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = decodedStatusListCwt.payload.statusList.statusList.slice(0, 3)
      expect(result).toEqual([1, 1, 1])
    })
  })

  suite('verifySignature', () => {
    test('should verify valid signature with signKey', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = await decodedStatusListCwt.verifySignature({ key: signKey }, sign1Context)
      expect(result).toBe(true)
    })

    test('should return false for invalid signature', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const wrongKey = CoseKey.fromJwk({
        kty: 'EC',
        crv: 'P-256',
        x: 'usWxHK2PmfnHKwXPS54m0kTcGJ20UiglWiGaWRNGKEY',
        y: 'IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btWRNGKEY',
      })

      const result = await decodedStatusListCwt.verifySignature({ key: wrongKey }, sign1Context)
      expect(result).toBe(false)
    })

    test('should verify a status list whose lst was not compressed at the level this library uses', async () => {
      // The reported bug: an issuer compressed `lst` at the zlib default level (`78 9c`) and signed
      // over those bytes, while we re-compressed at level 9 (`78 da`) before verifying. Build the
      // token straight from the COSE primitives, so none of the status list classes get a chance to
      // normalise the compression on the way in.
      const foreignLst = deflate(new StatusList([0, 1, 0, 0, 0, 0, 0, 0], 1).encodeStatusListIntoByteArray())
      expect(Buffer.from(foreignLst.slice(0, 2)).toString('hex')).toBe('789c')

      const foreignPayload = cborEncode(
        new Map<number, unknown>([
          [RegisteredCwtClaimKey.Subject, 'did:test'],
          [RegisteredCwtClaimKey.IssuedAt, Math.floor(Date.now() / 1000)],
          [
            StatusListCwtClaimKey.StatusList,
            new Map<string, unknown>([
              ['bits', 1],
              ['lst', foreignLst],
            ]),
          ],
        ])
      )

      const token = (
        await Sign1.create({
          protectedHeaders: new Map<number, unknown>([
            [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
            [RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListCwt],
          ]),
          payload: foreignPayload,
        }).sign({ signingKey: signKey, algorithm: SignatureAlgorithm.ES256 }, sign1Context)
      ).encode()

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      expect(await decodedStatusListCwt.verifySignature({ key: signKey }, sign1Context)).toBe(true)
      expect(decodedStatusListCwt.payload.statusList.getStatus(1)).toBe(1)

      // Not merely retained: the decoded payload also re-encodes to the issuer's exact bytes.
      expect(Buffer.from(decodedStatusListCwt.payload.encode()).toString('hex')).toBe(
        Buffer.from(foreignPayload).toString('hex')
      )
    })

    test('should verify against original token payload bytes instead of re-encoded payload bytes', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.signAndEncode(
        { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
        sign1Context
      )

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const originalEncode = decodedStatusListCwt.payload.encode.bind(decodedStatusListCwt.payload)
      ;(decodedStatusListCwt.payload as unknown as { encode: () => Uint8Array }).encode = () => {
        const payload = originalEncode()
        const tampered = new Uint8Array(payload)
        tampered[tampered.length - 1] ^= 0x01
        return tampered
      }

      const result = await decodedStatusListCwt.verifySignature({ key: signKey }, sign1Context)
      expect(result).toBe(true)
    })
  })

  suite('verifyAuthenticationCode', () => {
    test('should verify valid authentication code with macKey', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.authenticateAndEncode({ key: macKey }, mac0Context)

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const result = await decodedStatusListCwt.verifyAuthenticationCode({ key: macKey }, mac0Context)
      expect(result).toBe(true)
    })

    test('should return false for invalid authentication code', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.authenticateAndEncode({ key: macKey }, mac0Context)

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const wrongKey = CoseKey.create({ keyType: KeyType.Oct, k: new TextEncoder().encode('wrong-key') })
      const result = await decodedStatusListCwt.verifyAuthenticationCode({ key: wrongKey }, mac0Context)
      expect(result).toBe(false)
    })

    test('should verify MAC against original token payload bytes instead of re-encoded payload bytes', async () => {
      const statusListCwt = StatusListCwt.createFromStatusListAndSubject(
        { statusList: [0, 1, 0], bitsPerStatus: 1 },
        'did:test'
      )

      const token = await statusListCwt.authenticateAndEncode({ key: macKey }, mac0Context)

      const decodedStatusListCwt = StatusListCwt.fromToken(token)
      const originalEncode = decodedStatusListCwt.payload.encode.bind(decodedStatusListCwt.payload)
      ;(decodedStatusListCwt.payload as unknown as { encode: () => Uint8Array }).encode = () => {
        const payload = originalEncode()
        const tampered = new Uint8Array(payload)
        tampered[tampered.length - 1] ^= 0x01
        return tampered
      }

      const result = await decodedStatusListCwt.verifyAuthenticationCode({ key: macKey }, mac0Context)
      expect(result).toBe(true)
    })
  })
})
