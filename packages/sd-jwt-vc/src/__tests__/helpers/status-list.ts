import {
  type CreateStatusListJwtHeader,
  type CreateStatusListJwtPayload,
  type StatusList,
  signStatusListJwt,
} from '@owf/token-status-list'
import type { createTestKey } from './keys'

/** The uri the Status List Tokens of the tests are published at. */
export const statusListUri = 'https://example.com/status-list'

/** The current time in seconds. */
export const nowInSeconds = () => Math.floor(Date.now() / 1000)

/**
 * Signs a Status List Token for {@link statusListUri} with `key`, issued now. `payload` and `header`
 * are merged over the claims and the header a conformant token carries.
 *
 * The token is signed with a `custom` signer, so its header identifies no key unless `header` adds one.
 */
export async function signStatusList(
  key: ReturnType<typeof createTestKey>,
  statusList: StatusList,
  {
    payload,
    header,
  }: {
    payload?: Partial<CreateStatusListJwtPayload>
    header?: Omit<Partial<CreateStatusListJwtHeader>, 'alg'>
  } = {}
): Promise<string> {
  const { jwt } = await signStatusListJwt({
    statusList,
    payload: { iss: 'https://example.com', sub: statusListUri, iat: nowInSeconds(), ...payload },
    header,
    signer: { method: 'custom', alg: 'EdDSA' },
    signJwsCallback: key.signJws,
  })
  return jwt
}
