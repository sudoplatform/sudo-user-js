/*
 * Copyright © 2023 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
import { Logger } from '@sudoplatform/sudo-common'
import { CognitoAuth } from 'amazon-cognito-auth-js'
import { anything, capture, instance, mock, verify } from 'ts-mockito'
import { AuthenticationStore } from '../../src/core/auth-store'
import { DefaultKeyManager } from '../../src/core/key-manager'
import { CognitoAuthUI } from '../../src/user/auth'

const federatedSignInConfig = {
  appClientId: '120q904mra9d5l4psmvdbrgm49',
  signInRedirectUri: 'http://localhost:3000/callback',
  signOutRedirectUri: 'http://localhost:3000/',
  webDomain: 'id-dev-fsso-sudoplatform.auth.us-east-1.amazoncognito.com',
}

describe('CognitoAuthUI', () => {
  describe('sign in success handler', () => {
    it('should not log the Cognito session or its tokens', () => {
      const loggerMock = mock<Logger>()
      const authUI = new CognitoAuthUI(
        instance(mock<AuthenticationStore>()),
        federatedSignInConfig,
        instance(mock<DefaultKeyManager>()),
        instance(loggerMock),
      )
      const auth = (authUI as unknown as { auth: CognitoAuth }).auth
      const session = {
        idToken: 'secret_id_token',
        accessToken: 'secret_access_token',
        refreshToken: 'secret_refresh_token',
      }

      auth.userhandler.onSuccess(session as never)

      verify(loggerMock.info(anything())).once()
      verify(loggerMock.info(anything(), anything())).never()
      const [message] = capture(loggerMock.info).last()
      expect(message).toEqual('Successfully signed in.')
      expect(JSON.stringify(message)).not.toContain('secret_')
    })
  })
})
