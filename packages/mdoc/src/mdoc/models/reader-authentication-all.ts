import { CborStructure, DataItem } from '@owf/cose'
import { z } from 'zod'
import { DeviceRequestInfo, type DeviceRequestInfoEncodedStructure } from './device-request-info'
import { ItemsRequest, type ItemsRequestEncodedStructure } from './items-request'
import { SessionTranscript, zSessionTranscriptEncoded } from './session-transcript'

const zReaderAuthenticationAllEncoded = z.tuple([
  z.literal('ReaderAuthenticationAll'),
  zSessionTranscriptEncoded,
  z.array(z.instanceof<typeof DataItem<ItemsRequestEncodedStructure>>(DataItem)),
  z.instanceof<typeof DataItem<DeviceRequestInfoEncodedStructure>>(DataItem).nullable(),
])

const zReaderAuthenticationAllDecoded = z.object({
  sessionTranscript: z.instanceof(SessionTranscript),
  itemsRequests: z.array(z.instanceof(ItemsRequest)),
  deviceRequestInfo: z.instanceof(DeviceRequestInfo).nullable(),
})

export type ReaderAuthenticationAllDecodedStructure = z.infer<typeof zReaderAuthenticationAllDecoded>
export type ReaderAuthenticationAllEncodedStructure = z.infer<typeof zReaderAuthenticationAllEncoded>

export type ReaderAuthenticationAllOptions = {
  sessionTranscript: SessionTranscript
  /** The items request of every doc request, in the order of the device request */
  itemsRequests: Array<ItemsRequest>
  deviceRequestInfo?: DeviceRequestInfo
}

/**
 * What a `ReaderAuthAll` signs (ISO/IEC 18013-5 second edition 12.5). The device request info is null when the device
 * request has none.
 */
export class ReaderAuthenticationAll extends CborStructure<
  ReaderAuthenticationAllEncodedStructure,
  ReaderAuthenticationAllDecodedStructure
> {
  public static override get encodingSchema() {
    return z.codec(zReaderAuthenticationAllEncoded, zReaderAuthenticationAllDecoded, {
      decode: ([, sessionTranscript, itemsRequests, deviceRequestInfo]) => ({
        sessionTranscript: SessionTranscript.fromEncodedStructure(sessionTranscript),
        itemsRequests: itemsRequests.map((itemsRequest) => ItemsRequest.fromDataItem(itemsRequest)),
        deviceRequestInfo: deviceRequestInfo ? DeviceRequestInfo.fromDataItem(deviceRequestInfo) : null,
      }),
      encode: ({ sessionTranscript, itemsRequests, deviceRequestInfo }) =>
        [
          'ReaderAuthenticationAll',
          sessionTranscript.encodedStructure,
          // `ItemsRequestBytes` and `DeviceRequestInfoBytes` are signed as the mdoc reader sent them (18013-5 8.1).
          itemsRequests.map((itemsRequest) => itemsRequest.asDataItem),
          deviceRequestInfo ? deviceRequestInfo.asDataItem : null,
        ] satisfies ReaderAuthenticationAllEncodedStructure,
    })
  }

  public get sessionTranscript() {
    return this.structure.sessionTranscript
  }

  public get itemsRequests() {
    return this.structure.itemsRequests
  }

  public get deviceRequestInfo() {
    return this.structure.deviceRequestInfo
  }

  public static create(options: ReaderAuthenticationAllOptions): ReaderAuthenticationAll {
    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure({
      sessionTranscript: options.sessionTranscript,
      itemsRequests: options.itemsRequests,
      deviceRequestInfo: options.deviceRequestInfo ?? null,
    })
  }
}
