import { CborStructure, TypedMap, typedMap } from '@owf/cose'
import { z } from 'zod'

enum CapabilitiesKeys {
  ReaderAuthAllSupport = 3,
}

const zCapabilities = typedMap([[CapabilitiesKeys.ReaderAuthAllSupport, z.literal(true).exactOptional()]] as const, {
  keyLabels: CapabilitiesKeys,
})

export type CapabilitiesEncodedStructure = z.input<typeof zCapabilities>
export type CapabilitiesDecodedStructure = z.output<typeof zCapabilities>

export type CapabilitiesOptions = {
  /**
   * Whether the mdoc supports `readerAuthAll` in a device request. Its value is always true, so leave it out when the
   * mdoc doesn't support it.
   */
  readerAuthAllSupport?: true
}

/**
 * The optional features the mdoc supports, the `Capabilities` of a `DeviceEngagement` (ISO/IEC 18013-5 second edition).
 * Other capabilities are kept as received.
 */
export class Capabilities extends CborStructure<CapabilitiesEncodedStructure, CapabilitiesDecodedStructure> {
  public static override get encodingSchema() {
    return zCapabilities
  }

  /**
   * An mdoc reader should only send `readerAuthAll` when this is true (ISO/IEC 18013-5 second edition 10.2.6).
   */
  public get readerAuthAllSupport() {
    return this.structure.get(CapabilitiesKeys.ReaderAuthAllSupport) ?? false
  }

  public static create(options: CapabilitiesOptions): Capabilities {
    const map: CapabilitiesDecodedStructure = new TypedMap([])
    if (options.readerAuthAllSupport) map.set(CapabilitiesKeys.ReaderAuthAllSupport, true)

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }
}
