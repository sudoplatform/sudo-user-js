/*
 * Copyright © 2023 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/* Everything exported here is considered public API and is documented by typedoc. */
export { DefaultSudoUserClient } from './user/user-client'
export {
  GraphQLClient,
  GraphQLClientAuthMode,
  GraphQLClientOptions,
  TokenProvider,
  IAMCredentials,
} from './client/graphqlClient'

export * from './user/user-client-interface'
export {
  TESTAuthenticationProvider,
  LocalAuthenticationProvider,
  AuthenticationProvider,
} from './user/auth-provider'

export * from './user/error'
export { SudoPlatformSignInCallback } from './user/sign-in-callback'
export { SignInGuard } from './user/sign-in-guard'

/*
 * Private interfaces for support for other Sudo Platform
 * SDKs.
 */
export * as internal from './sdk'
