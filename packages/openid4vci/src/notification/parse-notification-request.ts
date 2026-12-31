import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { parseWithSchema } from '@owf/identity-common'
import { type NotificationRequest, zNotificationRequest } from './z-notification'

export interface ParseNotificationRequestOptions {
  /**
   * The JSON body of the notification request
   */
  notificationRequest: unknown
}

export interface ParseNotificationRequestReturn {
  notificationRequest: NotificationRequest
}

/**
 * @throws Oauth2ServerErrorResponseError - with `invalid_notification_request` if the request is invalid
 */
export function parseNotificationRequest(options: ParseNotificationRequestOptions): ParseNotificationRequestReturn {
  const parsed = parseWithSchema(zNotificationRequest, options.notificationRequest)
  if (!parsed.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidNotificationRequest,
        error_description: 'Error validating notification request',
      },
      parsed.issues,
      { schema: zNotificationRequest }
    )
  }

  return { notificationRequest: parsed.data }
}
