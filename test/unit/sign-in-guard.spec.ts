/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { instance, mock, reset, verify, when } from 'ts-mockito'
import {
  SignInGuard,
  SudoPlatformSignInCallback,
} from '../../src/user/sign-in-guard'
import { SudoUserClient } from '../../src/user/user-client-interface'

const userClientMock: SudoUserClient = mock()
const userClient = instance(userClientMock)

class TestSignInCallback implements SudoPlatformSignInCallback {
  signInCallCount = 0
  signInError?: Error

  async signIn(): Promise<void> {
    this.signInCallCount++
    if (this.signInError) {
      throw this.signInError
    }
  }
}

let callback: TestSignInCallback

afterEach(() => {
  reset(userClientMock)
})

describe('SignInGuard', () => {
  beforeEach(() => {
    callback = new TestSignInCallback()
  })

  describe('ensureSignedIn()', () => {
    it('should do nothing when no callback is set', async () => {
      const guard = new SignInGuard(userClient)

      await guard.ensureSignedIn()

      verify(userClientMock.isSignedIn()).never()
    })

    it('should do nothing when callback is set to undefined via setCallback', async () => {
      const guard = new SignInGuard(userClient, callback)
      guard.setCallback(undefined)

      await guard.ensureSignedIn()

      verify(userClientMock.isSignedIn()).never()
      expect(callback.signInCallCount).toBe(0)
    })

    it('should not invoke signIn when user is already signed in', async () => {
      when(userClientMock.isSignedIn()).thenResolve(true)
      const guard = new SignInGuard(userClient, callback)

      await guard.ensureSignedIn()

      verify(userClientMock.isSignedIn()).once()
      expect(callback.signInCallCount).toBe(0)
    })

    it('should invoke signIn when user is not signed in', async () => {
      when(userClientMock.isSignedIn()).thenResolve(false)
      const guard = new SignInGuard(userClient, callback)

      await guard.ensureSignedIn()

      verify(userClientMock.isSignedIn()).once()
      expect(callback.signInCallCount).toBe(1)
    })

    it('should invoke signIn when isSignedIn throws', async () => {
      when(userClientMock.isSignedIn()).thenReject(new Error('network error'))
      const guard = new SignInGuard(userClient, callback)

      await guard.ensureSignedIn()

      verify(userClientMock.isSignedIn()).once()
      expect(callback.signInCallCount).toBe(1)
    })

    it('should propagate errors thrown by the signIn callback', async () => {
      const signInError = new Error('sign-in failed')
      when(userClientMock.isSignedIn()).thenResolve(false)
      callback.signInError = signInError
      const guard = new SignInGuard(userClient, callback)

      await expect(guard.ensureSignedIn()).rejects.toThrow(signInError)
    })

    it('should use the callback provided at construction time', async () => {
      when(userClientMock.isSignedIn()).thenResolve(false)
      const guard = new SignInGuard(userClient, callback)

      await guard.ensureSignedIn()

      expect(callback.signInCallCount).toBe(1)
    })

    it('should use the callback updated via setCallback', async () => {
      when(userClientMock.isSignedIn()).thenResolve(false)
      const secondCallback = new TestSignInCallback()
      const guard = new SignInGuard(userClient, callback)
      guard.setCallback(secondCallback)

      await guard.ensureSignedIn()

      expect(callback.signInCallCount).toBe(0)
      expect(secondCallback.signInCallCount).toBe(1)
    })

    it('should use a snapshot of the callback at invocation time', async () => {
      // Simulates a race where setCallback(undefined) is called after the
      // local copy is taken but before signIn() is awaited.
      when(userClientMock.isSignedIn()).thenResolve(false)
      const guard = new SignInGuard(userClient, callback)
      // Override signIn to clear the guard's callback mid-flight
      callback.signIn = async () => {
        callback.signInCallCount++
        guard.setCallback(undefined)
      }

      await guard.ensureSignedIn()

      expect(callback.signInCallCount).toBe(1)
    })
  })
})
