import { CoseError } from '../cose/error'
import { Encoder, type Options } from './cbor-x'
import { DataItem } from './data-item'

export type CborOptions = Options & {
  unwrapTopLevelDataItem?: boolean
}

const encoderDefaults: CborOptions = {
  tagUint8Array: false,
  useRecords: false,
  mapsAsObjects: false,
  unwrapTopLevelDataItem: true,
  variableMapSize: true,
}

export const cborDecode = <T>(input: Uint8Array, options: CborOptions = encoderDefaults): T => {
  const params = { ...encoderDefaults, ...options }
  const enc = new Encoder(params)

  let decoded: unknown
  try {
    decoded = enc.decode(input)
  } catch (error) {
    // A structure an extension decodes, such as a tagged Sign1, already says what is wrong with it
    if (error instanceof CoseError) throw error

    // cbor-x errors ('Data read, but end of buffer not reached', 'Unexpected end of CBOR data',
    // ...) give no indication of what was being decoded. Wrap them so callers can tell a
    // malformed input apart from a structurally valid one that failed validation later on.
    throw new CoseError(
      `Unable to decode ${input.length} bytes as CBOR: ${error instanceof Error ? error.message : String(error)}`,
      { code: 'invalid_format', context: { format: 'cbor' }, cause: error }
    )
  }

  return params.unwrapTopLevelDataItem && typeof decoded === 'object' && decoded instanceof DataItem
    ? (decoded.data as T)
    : (decoded as T)
}

export const cborEncode = (obj: unknown, options: Options = encoderDefaults): Uint8Array => {
  const params = { ...encoderDefaults, ...options }
  const enc = new Encoder(params)

  try {
    return Uint8Array.from(enc.encode(obj))
  } catch (error) {
    throw new CoseError(`Unable to encode value as CBOR: ${error instanceof Error ? error.message : String(error)}`, {
      code: 'invalid_argument',
      cause: error,
    })
  }
}
