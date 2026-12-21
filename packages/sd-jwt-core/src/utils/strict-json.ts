import { base64urlDecodeJson, IdentityCommonError } from '@owf/identity-common'
import { SdJwtError } from './error'

/**
 * Decode base64url encoded JSON with {@link base64urlDecodeJson}, rethrowing failures as an
 * `SdJwtError` with the given message, its issues and itself as `cause`.
 */
export const decodeBase64urlJsonStrict = <T>(encoded: string, errorMessage: string): T => {
  try {
    return base64urlDecodeJson<T>(encoded)
  } catch (error) {
    if (!(error instanceof IdentityCommonError)) throw error
    throw new SdJwtError(errorMessage, { issues: error.issues, cause: error })
  }
}
