/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { SudoUserClient } from './user-client-interface'
import { SudoPlatformSignInCallback } from './sign-in-callback'

export { SudoPlatformSignInCallback }

/**
 * A reusable helper class that provides sign-in checking functionality for Sudo Platform libraries.
 *
 * This class encapsulates the logic for checking if a user is signed in and invoking a callback
 * to handle sign-in when needed. It is designed to be used by any SudoPlatform Client
 * to provide consistent sign-in callback behavior across the platform.
 */
export class SignInGuard {
  private readonly userClient: SudoUserClient
  private callbackRef?: SudoPlatformSignInCallback

  constructor(
    userClient: SudoUserClient,
    callback?: SudoPlatformSignInCallback,
  ) {
    this.userClient = userClient
    this.callbackRef = callback
  }

  /**
   * Sets the callback to be invoked when sign-in is required.
   *
   * @param callback A callback implementing {@link SudoPlatformSignInCallback},
   *   or undefined to disable sign-in checking.
   */
  setCallback(callback?: SudoPlatformSignInCallback): void {
    this.callbackRef = callback
  }

  /**
   * Checks if the user is signed in and invokes the callback if needed.
   *
   * This method performs the following:
   * 1. If no callback is set, returns immediately (backward-compatible behaviour).
   * 2. Checks if the user is signed in using {@link SudoUserClient.isSignedIn}.
   * 3. If not signed in, invokes the callback's {@link SudoPlatformSignInCallback.signIn} method.
   *
   * @throws Any error thrown by the callback's signIn() method, or errors from
   *   checking sign-in status (sign-in status errors are swallowed and treated as
   *   "not signed in").
   */
  async ensureSignedIn(): Promise<void> {
    // Take a local copy so a concurrent setCallback(undefined) cannot nullify
    // the reference between the check and the invocation.
    const callback = this.callbackRef

    // No callback configured – skip check (backward-compatible behaviour)
    if (!callback) {
      return
    }

    // Check if the user is signed in; treat errors as "not signed in"
    let isSignedIn: boolean
    try {
      isSignedIn = await this.userClient.isSignedIn()
    } catch {
      isSignedIn = false
    }

    // If not signed in, invoke the callback
    if (!isSignedIn) {
      await callback.signIn()
    }
  }
}
