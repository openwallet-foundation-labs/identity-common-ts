import { type CallbackContext, fetchWellKnownMetadata, Oauth2Error } from '@openid4vc/oauth2'
import { joinUriParts, URL } from '@openid4vc/utils'
import {
  CommonMediaTypes,
  IdentityError,
  isFetchFailedRequestError,
  parseWithErrorHandling,
} from '@owf/identity-common'
import { type DecodeJwtResult, decodeJwt, type JwsSignerWithJwk, verifyJwt, zCompactJwt } from '@owf/jose'
import type { CredentialFormatIdentifier } from '../../formats/credential'
import type { Openid4vciVersion } from '../../version'
import type { IssuerMetadataResult } from '../fetch-issuer-metadata'
import {
  allCredentialIssuerMetadataFormatIdentifiers,
  type CredentialConfigurationSupportedWithFormats,
  type CredentialConfigurationsSupported,
  type CredentialConfigurationsSupportedWithFormats,
  type CredentialIssuerMetadata,
  zCredentialConfigurationSupportedWithFormats,
  zCredentialIssuerMetadataWithDraftVersion,
} from './z-credential-issuer-metadata'
import {
  zSignedCredentialIssuerMetadataHeader,
  zSignedCredentialIssuerMetadataPayload,
} from './z-signed-credential-issuer-metadata'

const wellKnownCredentialIssuerSuffix = '.well-known/openid-credential-issuer'

export interface FetchCredentialIssuerMetadataOptions {
  /**
   * Callbacks for fetching the credential issuer metadata. The `verifyJws`
   * callback is required unless `signedMetadata` is `disallowed`.
   */
  callbacks?: Partial<Pick<CallbackContext, 'fetch' | 'fetchLimits' | 'verifyJws'>>

  /**
   * Whether the credential issuer metadata must be signed. This is sent as the `Accept` header.
   * - `required`: only accept signed metadata
   * - `preferred`: accept signed and unsigned metadata, asking the issuer for signed metadata first.
   *   Signed metadata that fails verification results in an error, without falling back to unsigned metadata.
   * - `disallowed`: only accept unsigned metadata
   *
   * @default 'preferred' if a `verifyJws` callback is provided, otherwise 'disallowed'
   */
  signedMetadata?: 'required' | 'preferred' | 'disallowed'

  /**
   * Only used for verifying signed issuer metadata. If not provided
   * current time will be used
   */
  now?: Date

  /**
   * Only used for verifying signed issuer metadata. Allowed clock skew in seconds for the `exp`, `nbf`
   * and `iat` checks.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export interface CredentialIssuerMetadataSigned {
  jwt: DecodeJwtResult<typeof zSignedCredentialIssuerMetadataHeader, typeof zSignedCredentialIssuerMetadataPayload>
  signer: JwsSignerWithJwk
}

export interface FetchCredentialIssuerMetadataReturn {
  /**
   * The credential issuer metadata, optionally transformed to Draft 14+ syntax
   */
  credentialIssuerMetadata: CredentialIssuerMetadata

  /**
   * The original draft version of the credential issuer metadata
   */
  originalDraftVersion: Openid4vciVersion

  /**
   * Metadata about the signed issuer metadata, if the metadata was signed.
   */
  signed?: CredentialIssuerMetadataSigned
}

/**
 * @inheritdoc {@link fetchWellKnownMetadata}
 */
export async function fetchCredentialIssuerMetadata(
  credentialIssuer: string,
  options?: FetchCredentialIssuerMetadataOptions
): Promise<FetchCredentialIssuerMetadataReturn | null> {
  const parsedIssuerUrl = new URL(credentialIssuer)

  const legacyWellKnownMetadataUrl = joinUriParts(credentialIssuer, [wellKnownCredentialIssuerSuffix])
  const wellKnownMetadataUrlWithoutTrailingSlash = joinUriParts(parsedIssuerUrl.origin, [
    wellKnownCredentialIssuerSuffix,
    parsedIssuerUrl.pathname,
  ])
  // Unlike RFC 8414 Section 3.1, OpenID4VCI 1.0 Section 12.2.2 does not remove a trailing slash of the issuer
  const wellKnownMetadataUrl = credentialIssuer.endsWith('/')
    ? `${wellKnownMetadataUrlWithoutTrailingSlash}/`
    : wellKnownMetadataUrlWithoutTrailingSlash

  const signedMetadata = options?.signedMetadata ?? (options?.callbacks?.verifyJws ? 'preferred' : 'disallowed')
  const acceptedContentTypeBySignedMetadata = {
    required: [CommonMediaTypes.Jwt],
    preferred: [CommonMediaTypes.Jwt, CommonMediaTypes.Json],
    disallowed: [CommonMediaTypes.Json],
  } satisfies Record<typeof signedMetadata, [string, ...string[]]>

  // The value determines the Accept header, so we only allow the supported values
  if (signedMetadata !== 'required' && signedMetadata !== 'preferred' && signedMetadata !== 'disallowed') {
    throw new Oauth2Error(
      `The 'signedMetadata' option must be one of 'required', 'preferred' or 'disallowed', received '${signedMetadata}'.`
    )
  }

  if (signedMetadata !== 'disallowed' && !options?.callbacks?.verifyJws) {
    throw new Oauth2Error(
      `Signed credential issuer metadata is ${signedMetadata}, but no 'verifyJws' callback provided to fetch credential issuer metadata method.`
    )
  }

  const acceptedContentType: [string, ...string[]] = acceptedContentTypeBySignedMetadata[signedMetadata]

  // Either unsigned metadata or signed JWT
  const zResponse = zCredentialIssuerMetadataWithDraftVersion.or(zCompactJwt)

  let result = null
  let firstError = null
  // The url that served the metadata, for the error messages
  let metadataUrl = wellKnownMetadataUrl

  // credential issuer param MUST match
  const assertCredentialIssuerMatches = (metadata: FetchCredentialIssuerMetadataReturn, url: string) => {
    const { credential_issuer } = metadata.credentialIssuerMetadata
    if (credential_issuer !== credentialIssuer) {
      throw new Oauth2Error(
        `The 'credential_issuer' parameter '${credential_issuer}' in the well known credential issuer metadata at '${url}' does not match the provided credential issuer '${credentialIssuer}'.`
      )
    }
  }

  // If the metadata is not available at the well-known url, fetch it at the url without the trailing slash, where some
  // issuers publish it, and then at the legacy url. These are the same if the issuer has no trailing slash or subpath.
  for (const url of new Set([
    wellKnownMetadataUrl,
    wellKnownMetadataUrlWithoutTrailingSlash,
    legacyWellKnownMetadataUrl,
  ])) {
    metadataUrl = url
    // Issuers that only publish their metadata at one of the other urls may answer this one with anything, e.g. a 403, a
    // catch-all page or the metadata of another issuer, so no unusable response prevents the other urls from being tried.
    const isTrailingSlashUrl = url === wellKnownMetadataUrl && url !== wellKnownMetadataUrlWithoutTrailingSlash
    try {
      const response = await fetchWellKnownMetadata(url, zResponse, {
        type: 'credentialIssuerMetadata',
        fetch: options?.callbacks?.fetch,
        fetchLimits: options?.callbacks?.fetchLimits,
        acceptedContentType,
      })
      // Signed metadata is checked when it is verified, which does not fall back
      if (isTrailingSlashUrl && response && typeof response !== 'string') assertCredentialIssuerMatches(response, url)

      result = response
      if (result) break
    } catch (error) {
      // If an earlier attempt also errored, throw that original error
      firstError ??= error
      if (isTrailingSlashUrl) continue
      // An error response or metadata that does not validate is thrown. A failed request, e.g. because a CORS-policy
      // blocked it, is kept, and thrown if the other urls fail too.
      if (error instanceof IdentityError && !isFetchFailedRequestError(error)) throw firstError
    }
  }

  if (!result && firstError) {
    throw firstError
  }

  let issuerMetadataWithVersion: FetchCredentialIssuerMetadataReturn | null = null

  if (typeof result === 'string') {
    // We won't reach this, as we already check this for the signed metadata option.
    // Mainly to make TS happy
    if (!options?.callbacks?.verifyJws) {
      throw new Oauth2Error(
        `Unable to verify signed credential issuer metadata, no 'verifyJws' callback provided to fetch credential issuer metadata method.`
      )
    }
    const decodedJwt = decodeJwt({
      jwt: result,
      headerSchema: zSignedCredentialIssuerMetadataHeader,
      payloadSchema: zSignedCredentialIssuerMetadataPayload,
    })
    const { payload } = decodedJwt

    const verifyResult = await verifyJwt({
      jwt: decodedJwt,
      verifyJwsCallback: options.callbacks.verifyJws,
      // The wallet must trust the signer of the metadata (OpenID4VCI 1.0 Section 12.2.3), which `verifyJws` decides,
      // also for a DID. A key in a `jwk` header comes from the metadata itself, so anyone could sign for any issuer.
      allowedSignerMethods: ['x5c', 'federation', 'custom', 'did'],
      now: options.now,
      skewSeconds: options.allowedSkewInSeconds,
      expectedSubject: credentialIssuer,
      errorMessage: `Verification of the signed credential issuer metadata at '${metadataUrl}' failed`,
    })

    const issuerMetadata = parseWithErrorHandling(
      zCredentialIssuerMetadataWithDraftVersion,
      payload,
      'Unable to determine version for signed issuer metadata'
    )

    issuerMetadataWithVersion = {
      ...issuerMetadata,
      signed: {
        signer: verifyResult.signer,
        jwt: decodedJwt,
      },
    }
  } else if (result) {
    issuerMetadataWithVersion = result
  }

  if (issuerMetadataWithVersion) assertCredentialIssuerMatches(issuerMetadataWithVersion, metadataUrl)

  return issuerMetadataWithVersion
}

/**
 * Extract credential configuration supported entries where the `format` is known to this
 * library and the configuration validates correctly. Should be ran only after verifying
 * the credential issuer metadata structure, so we can be certain that if the `format`
 * matches the other format specific requirements are also met.
 *
 * Validation is done when resolving issuer metadata, or when calling `createIssuerMetadata`.
 */
export function extractKnownCredentialConfigurationSupportedFormats(
  credentialConfigurationsSupported: CredentialConfigurationsSupported
): CredentialConfigurationsSupportedWithFormats {
  return Object.fromEntries(
    Object.entries(credentialConfigurationsSupported).filter(
      (entry): entry is [string, CredentialConfigurationSupportedWithFormats] => {
        // Type guard to ensure that the returned entries have known formats
        const credentialConfiguration = zCredentialConfigurationSupportedWithFormats.safeParse(entry[1]) // Validate structure
        if (!credentialConfiguration.success) {
          return false
        }
        return allCredentialIssuerMetadataFormatIdentifiers.includes(
          credentialConfiguration.data.format as CredentialFormatIdentifier
        )
      }
    )
  )
}

/**
 * Get a known credential configuration supported by its id, it will throw an error if the configuration
 * is not found or if its found but the credential configuration is invalid.
 */
export function getKnownCredentialConfigurationSupportedById(
  issuerMetadata: IssuerMetadataResult,
  credentialConfigurationId: string
) {
  const configuration = issuerMetadata.credentialIssuer.credential_configurations_supported[credentialConfigurationId]

  if (!configuration) {
    throw new Oauth2Error(
      `Credential configuration with id '${credentialConfigurationId}' not found in credential configurations supported.`
    )
  }

  if (!issuerMetadata.knownCredentialConfigurations[credentialConfigurationId]) {
    parseWithErrorHandling(
      zCredentialConfigurationSupportedWithFormats,
      configuration,
      `Credential configuration with id '${credentialConfigurationId}' is not valid`
    )
  }

  return issuerMetadata.knownCredentialConfigurations[credentialConfigurationId]
}
