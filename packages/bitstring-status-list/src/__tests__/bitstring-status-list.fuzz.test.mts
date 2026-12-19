import { test } from '@fast-check/vitest'
import { base64url } from '@owf/identity-common'
import * as fc from 'fast-check'
import { gzip } from 'pako'
import { describe, expect } from 'vitest'
import { BitstringStatusList, BitstringStatusListValidationError, validateBitstringStatusListEntry } from '../index'

const ENTRY = {
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '94567',
  statusListCredential: 'https://example.com/credentials/status/3',
}

const ENTRY_MEMBERS = [...Object.keys(ENTRY), 'id', 'statusSize', 'statusMessage', 'statusReference']

function expectValidationError(run: () => unknown) {
  try {
    run()
  } catch (error) {
    expect(error).toBeInstanceOf(BitstringStatusListValidationError)
  }
}

describe('Bitstring Status List fuzzing', () => {
  test.prop([fc.string()])('fromEncodedList rejects any string with a validation error only', (encodedList) => {
    expectValidationError(() => BitstringStatusList.fromEncodedList(encodedList))
  })

  test.prop([fc.uint8Array()])('fromEncodedList rejects any bytes with a validation error only', (bytes) => {
    expectValidationError(() => BitstringStatusList.fromEncodedList(`u${base64url.encode(bytes)}`))
  })

  test.prop([fc.uint8Array({ minLength: 1, maxLength: 64 }), fc.nat(), fc.integer({ min: 1, max: 255 })])(
    'fromEncodedList rejects corrupted GZIP data with a validation error only',
    (bitstring, position, change) => {
      const compressed = gzip(bitstring)
      compressed[position % compressed.length] ^= change
      expectValidationError(() => BitstringStatusList.fromEncodedList(`u${base64url.encode(compressed)}`))
    }
  )

  test.prop([fc.anything(), fc.anything()])(
    'validateBitstringStatusListEntry rejects any input with a validation error only',
    (credentialStatus, statusListCredential) => {
      expectValidationError(() => validateBitstringStatusListEntry({ credentialStatus, statusListCredential }))
    }
  )

  test.prop([fc.dictionary(fc.constantFrom(...ENTRY_MEMBERS), fc.anything()), fc.uint8Array({ maxLength: 64 })])(
    'validateBitstringStatusListEntry returns a status that fits its statusSize, or a validation error',
    (members, bitstring) => {
      const credentialStatus: Record<string, unknown> = { ...ENTRY, ...members }
      const statusListCredential = {
        type: ['VerifiableCredential', 'BitstringStatusListCredential'],
        credentialSubject: {
          type: 'BitstringStatusList',
          statusPurpose: credentialStatus.statusPurpose,
          encodedList: `u${base64url.encode(gzip(bitstring))}`,
        },
      }

      expectValidationError(() => {
        const result = validateBitstringStatusListEntry({
          credentialStatus,
          statusListCredential,
          minimumNumberOfEntries: 0,
        })
        const statusSize = typeof credentialStatus.statusSize === 'number' ? credentialStatus.statusSize : 1
        expect(Number.isSafeInteger(result.status) && result.status < 2 ** statusSize).toBe(true)
        expect(result.valid).toBe(result.status === 0)
      })
    }
  )

  test.prop([fc.integer({ min: 1, max: 9 }), fc.array(fc.tuple(fc.nat(), fc.nat()), { maxLength: 20 })])(
    'setStatus writes only its own status, and toEncodedList keeps it',
    (statusSize, writes) => {
      const statusList = BitstringStatusList.create({ statusSize })
      const expected = new Map<number, number>()
      for (const [position, value] of writes) {
        const index = position % statusList.numberOfEntries
        const status = value % 2 ** statusSize
        statusList.setStatus(index, status)
        expected.set(index, status)
      }

      const read = BitstringStatusList.fromEncodedList(statusList.toEncodedList(), { statusSize })
      for (const index of expected.keys()) {
        for (const neighbour of [index - 1, index, index + 1]) {
          if (neighbour < 0 || neighbour >= read.numberOfEntries) continue
          expect(read.getStatus(neighbour)).toBe(expected.get(neighbour) ?? 0)
        }
      }
    }
  )
})
