/*
 * Copyright © 2023 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { generateKeyPair } from 'crypto'
import { promisify } from 'util'
import { jwt } from '../../src/utils/jwt'

const generateKeyPairAsync = promisify(generateKeyPair) as any

describe('JWT Browser Implementation (jose)', () => {
  describe('decode', () => {
    it('should decode a valid JWT token', () => {
      const token =
        'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.signature'

      const decoded = jwt.decode(token)

      expect(decoded).not.toBeNull()
      expect(decoded?.header).toEqual({
        alg: 'RS256',
        typ: 'JWT',
      })
      expect(decoded?.payload).toContain('John Doe')
    })

    it('should return null for invalid token', () => {
      const invalidToken = 'invalid.token'
      const decoded = jwt.decode(invalidToken)
      expect(decoded).toBeNull()
    })
  })

  describe('sign and verify', () => {
    let publicKey: string
    let privateKey: string

    beforeAll(async () => {
      const keyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem',
        },
      })

      publicKey = keyPair.publicKey
      privateKey = keyPair.privateKey
    })

    it('should sign a JWT token', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user', name: 'Test User' }

      const token = await jwt.sign({ header, payload, privateKey })

      expect(token).toBeDefined()
      expect(typeof token).toBe('string')
      expect(token.split('.')).toHaveLength(3)
    })

    it('should verify a valid JWT token', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user', name: 'Test User' }

      const token = await jwt.sign({ header, payload, privateKey })
      const isValid = await jwt.verify(token, 'RS256', publicKey)

      expect(isValid).toBe(true)
    })

    it('should fail to verify token with wrong public key', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user', name: 'Test User' }

      const token = await jwt.sign({ header, payload, privateKey })

      const wrongKeyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem',
        },
      })

      const isValid = await jwt.verify(token, 'RS256', wrongKeyPair.publicKey)

      expect(isValid).toBe(false)
    })

    it('should fail to verify tampered token', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user', name: 'Test User' }

      const token = await jwt.sign({ header, payload, privateKey })

      const parts = token.split('.')
      parts[1] = parts[1] + 'tampered'
      const tamperedToken = parts.join('.')

      const isValid = await jwt.verify(tamperedToken, 'RS256', publicKey)

      expect(isValid).toBe(false)
    })
  })
})
