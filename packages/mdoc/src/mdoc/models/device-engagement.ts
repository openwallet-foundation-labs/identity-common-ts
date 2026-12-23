import { TypedMap, typedMap } from '@owf/cose'
import { z } from 'zod'
import { OriginalBytesCborStructure } from '../original-bytes-cbor-structure'
import { Capabilities, type CapabilitiesEncodedStructure } from './capabilities'
import { DeviceRetrievalMethod, type DeviceRetrievalMethodEncodedStructure } from './device-retrieval-method'
import { ProtocolInfo, type ProtocolInfoStructure } from './protocol-info'
import { Security, type SecurityEncodedStructure } from './security'
import { ServerRetrievalMethod, type ServerRetrievalMethodEncodedStructure } from './server-retrieval-method'

enum DeviceEngagementKeys {
  Version = 0,
  Security = 1,
  DeviceRetrievalMethods = 2,
  ServerRetrievalMethods = 3,
  ProtocolInfo = 4,
  Capabilities = 6,
}

const zDeviceEngagement = typedMap([
  [DeviceEngagementKeys.Version, z.string()],
  [DeviceEngagementKeys.Security, z.instanceof(Security)],
  [DeviceEngagementKeys.DeviceRetrievalMethods, z.array(z.instanceof(DeviceRetrievalMethod)).exactOptional()],
  // 18013-5 8.2.1.1: ServerRetrievalMethods = { ? "webApi" : WebApi, ? "oidc" : Oidc }, a single map.
  [DeviceEngagementKeys.ServerRetrievalMethods, z.instanceof(ServerRetrievalMethod).exactOptional()],
  [DeviceEngagementKeys.ProtocolInfo, z.instanceof(ProtocolInfo).exactOptional()],
  [DeviceEngagementKeys.Capabilities, z.instanceof(Capabilities).exactOptional()],
] as const)

export type DeviceEngagementEncodedStructure = z.input<typeof zDeviceEngagement>
export type DeviceEngagementDecodedStructure = z.output<typeof zDeviceEngagement>

export type DeviceEngagementOptions = {
  version: string
  security: Security
  deviceRetrievalMethods?: Array<DeviceRetrievalMethod>
  serverRetrievalMethods?: ServerRetrievalMethod
  protocolInfo?: ProtocolInfo
  /** Added by the second edition of ISO/IEC 18013-5, whose device engagement has version `'1.1'` */
  capabilities?: Capabilities
}

export class DeviceEngagement extends OriginalBytesCborStructure<
  DeviceEngagementEncodedStructure,
  DeviceEngagementDecodedStructure
> {
  public static override get encodingSchema() {
    return z.codec(zDeviceEngagement.in, zDeviceEngagement.out, {
      decode: (input) => {
        const map: DeviceEngagementDecodedStructure = TypedMap.fromMap(input)

        map.set(
          DeviceEngagementKeys.Security,
          Security.fromEncodedStructure(input.get(DeviceEngagementKeys.Security) as SecurityEncodedStructure)
        )

        if (input.has(DeviceEngagementKeys.DeviceRetrievalMethods)) {
          const deviceMethods = input.get(
            DeviceEngagementKeys.DeviceRetrievalMethods
          ) as DeviceRetrievalMethodEncodedStructure[]
          map.set(
            DeviceEngagementKeys.DeviceRetrievalMethods,
            deviceMethods.map((encoded) => DeviceRetrievalMethod.fromEncodedStructure(encoded))
          )
        }

        if (input.has(DeviceEngagementKeys.ServerRetrievalMethods)) {
          map.set(
            DeviceEngagementKeys.ServerRetrievalMethods,
            ServerRetrievalMethod.fromEncodedStructure(
              input.get(DeviceEngagementKeys.ServerRetrievalMethods) as ServerRetrievalMethodEncodedStructure
            )
          )
        }

        if (input.has(DeviceEngagementKeys.ProtocolInfo)) {
          map.set(
            DeviceEngagementKeys.ProtocolInfo,
            ProtocolInfo.fromEncodedStructure(input.get(DeviceEngagementKeys.ProtocolInfo) as ProtocolInfoStructure)
          )
        }

        if (input.has(DeviceEngagementKeys.Capabilities)) {
          map.set(
            DeviceEngagementKeys.Capabilities,
            Capabilities.fromEncodedStructure(
              input.get(DeviceEngagementKeys.Capabilities) as CapabilitiesEncodedStructure
            )
          )
        }

        return map
      },
      encode: (output) => {
        const map = output.toMap() as Map<unknown, unknown>

        map.set(DeviceEngagementKeys.Security, output.get(DeviceEngagementKeys.Security).encodedStructure)

        const deviceRetrievalMethods = output.get(DeviceEngagementKeys.DeviceRetrievalMethods)
        if (deviceRetrievalMethods) {
          map.set(
            DeviceEngagementKeys.DeviceRetrievalMethods,
            deviceRetrievalMethods.map((drm) => drm.encodedStructure)
          )
        }

        const serverRetrievalMethods = output.get(DeviceEngagementKeys.ServerRetrievalMethods)
        if (serverRetrievalMethods) {
          map.set(DeviceEngagementKeys.ServerRetrievalMethods, serverRetrievalMethods.encodedStructure)
        }

        const protocolInfo = output.get(DeviceEngagementKeys.ProtocolInfo)
        if (protocolInfo) {
          map.set(DeviceEngagementKeys.ProtocolInfo, protocolInfo.encodedStructure)
        }

        const capabilities = output.get(DeviceEngagementKeys.Capabilities)
        if (capabilities) {
          map.set(DeviceEngagementKeys.Capabilities, capabilities.encodedStructure)
        }

        return map
      },
    })
  }

  public get version() {
    return this.structure.get(DeviceEngagementKeys.Version)
  }

  public get security() {
    return this.structure.get(DeviceEngagementKeys.Security)
  }

  public get deviceRetrievalMethods() {
    return this.structure.get(DeviceEngagementKeys.DeviceRetrievalMethods)
  }

  public get serverRetrievalMethods() {
    return this.structure.get(DeviceEngagementKeys.ServerRetrievalMethods)
  }

  public get protocolInfo() {
    return this.structure.get(DeviceEngagementKeys.ProtocolInfo)
  }

  public get capabilities() {
    return this.structure.get(DeviceEngagementKeys.Capabilities)
  }

  public static create(options: DeviceEngagementOptions): DeviceEngagement {
    const map: DeviceEngagementDecodedStructure = new TypedMap([
      [DeviceEngagementKeys.Version, options.version],
      [DeviceEngagementKeys.Security, options.security],
    ])

    if (options.deviceRetrievalMethods !== undefined) {
      map.set(DeviceEngagementKeys.DeviceRetrievalMethods, options.deviceRetrievalMethods)
    }

    if (options.serverRetrievalMethods !== undefined) {
      map.set(DeviceEngagementKeys.ServerRetrievalMethods, options.serverRetrievalMethods)
    }

    if (options.protocolInfo !== undefined) {
      map.set(DeviceEngagementKeys.ProtocolInfo, options.protocolInfo)
    }

    if (options.capabilities !== undefined) {
      map.set(DeviceEngagementKeys.Capabilities, options.capabilities)
    }

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }
}
