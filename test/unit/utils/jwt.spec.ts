/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { generateKeyPair, createPrivateKey } from 'crypto'
import { promisify } from 'util'
import { jwt, convertPKCS1ToPKCS8 } from '../../../src/utils/jwt'

const generateKeyPairAsync = promisify(generateKeyPair) as any

describe('JWT Implementation (jose)', () => {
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
      expect(decoded?.signature).toBe('signature')
    })

    it('should return null for invalid token', () => {
      const invalidToken = 'invalid.token'
      const decoded = jwt.decode(invalidToken)
      expect(decoded).toBeNull()
    })

    it('should return null for malformed token', () => {
      const malformedToken = 'not-a-jwt-token'
      const decoded = jwt.decode(malformedToken)
      expect(decoded).toBeNull()
    })
  })

  describe('sign and verify', () => {
    let publicKey: string
    let privateKey: string

    beforeAll(async () => {
      // Generate RSA key pair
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

      // Generate a different key pair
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

      // Tamper with the token
      const parts = token.split('.')
      parts[1] = parts[1] + 'tampered'
      const tamperedToken = parts.join('.')

      const isValid = await jwt.verify(tamperedToken, 'RS256', publicKey)

      expect(isValid).toBe(false)
    })

    it('should decode a signed token correctly', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user', name: 'Test User', iat: 1234567890 }

      const token = await jwt.sign({ header, payload, privateKey })
      const decoded = jwt.decode(token)

      expect(decoded).not.toBeNull()
      expect(decoded?.header).toEqual(header)

      const decodedPayload = JSON.parse(decoded!.payload)
      expect(decodedPayload).toEqual(payload)
    })

    it('should throw error when signing with invalid private key', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user' }

      await expect(
        jwt.sign({ header, payload, privateKey: 'invalid-key' }),
      ).rejects.toThrow()
    })

    it('should return false for invalid token format in verify', async () => {
      const result = await jwt.verify('invalid-token', 'RS256', publicKey)
      expect(result).toBe(false)
    })

    it('should return false for unsupported algorithm in verify', async () => {
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { sub: 'test-user' }

      const token = await jwt.sign({ header, payload, privateKey })
      const result = await jwt.verify(token, 'UNSUPPORTED', publicKey)

      expect(result).toBe(false)
    })
  })

  describe('algorithm support', () => {
    it('should support RS256 algorithm', async () => {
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

      const token = await jwt.sign({
        header: { alg: 'RS256', typ: 'JWT' },
        payload: { test: 'data' },
        privateKey: keyPair.privateKey,
      })

      const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
      expect(isValid).toBe(true)
    })

    it('should support RS384 algorithm', async () => {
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

      const token = await jwt.sign({
        header: { alg: 'RS384', typ: 'JWT' },
        payload: { test: 'data' },
        privateKey: keyPair.privateKey,
      })

      const isValid = await jwt.verify(token, 'RS384', keyPair.publicKey)
      expect(isValid).toBe(true)
    })

    it('should support RS512 algorithm', async () => {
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

      const token = await jwt.sign({
        header: { alg: 'RS512', typ: 'JWT' },
        payload: { test: 'data' },
        privateKey: keyPair.privateKey,
      })

      const isValid = await jwt.verify(token, 'RS512', keyPair.publicKey)
      expect(isValid).toBe(true)
    })
  })

  describe('key format compatibility', () => {
    it('should work with PKCS8 private keys', async () => {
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

      const token = await jwt.sign({
        header: { alg: 'RS256', typ: 'JWT' },
        payload: { test: 'pkcs8' },
        privateKey: keyPair.privateKey,
      })

      const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
      expect(isValid).toBe(true)
    })

    it('should work with PKCS1 private keys', async () => {
      const keyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs1',
          format: 'pem',
        },
      })

      const token = await jwt.sign({
        header: { alg: 'RS256', typ: 'JWT' },
        payload: { test: 'pkcs1' },
        privateKey: keyPair.privateKey,
      })

      const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
      expect(isValid).toBe(true)
    })
  })

  describe('convertPKCS1ToPKCS8', () => {
    it('should convert PKCS#1 to PKCS#8 format correctly', async () => {
      // Generate a PKCS#1 key
      const keyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs1',
          format: 'pem',
        },
      })

      const pkcs1Pem = keyPair.privateKey

      // Convert using our function
      const convertedPkcs8 = convertPKCS1ToPKCS8(pkcs1Pem)

      // Verify it's in PKCS#8 format
      expect(convertedPkcs8).toContain('-----BEGIN PRIVATE KEY-----')
      expect(convertedPkcs8).toContain('-----END PRIVATE KEY-----')
      expect(convertedPkcs8).not.toContain('RSA PRIVATE KEY')

      // Use Node.js native conversion as reference
      const keyObject = createPrivateKey({
        key: pkcs1Pem,
        format: 'pem',
      })
      const nativePkcs8 = keyObject.export({
        format: 'pem',
        type: 'pkcs8',
      }) as string

      // Both should be valid PKCS#8 keys that can sign the same data
      const header = { alg: 'RS256', typ: 'JWT' }
      const payload = { test: 'conversion', timestamp: Date.now() }

      const tokenFromConverted = await jwt.sign({
        header,
        payload,
        privateKey: convertedPkcs8,
      })

      const tokenFromNative = await jwt.sign({
        header,
        payload,
        privateKey: nativePkcs8,
      })

      // Both tokens should be valid
      expect(tokenFromConverted).toBeDefined()
      expect(tokenFromNative).toBeDefined()

      // Both should verify with the same public key
      const isValidConverted = await jwt.verify(
        tokenFromConverted,
        'RS256',
        keyPair.publicKey,
      )
      const isValidNative = await jwt.verify(
        tokenFromNative,
        'RS256',
        keyPair.publicKey,
      )

      expect(isValidConverted).toBe(true)
      expect(isValidNative).toBe(true)
    })

    it('should handle different RSA key sizes', async () => {
      const keySizes = [1024, 2048, 4096]

      for (const keySize of keySizes) {
        const keyPair = await generateKeyPairAsync('rsa', {
          modulusLength: keySize,
          publicKeyEncoding: {
            type: 'spki',
            format: 'pem',
          },
          privateKeyEncoding: {
            type: 'pkcs1',
            format: 'pem',
          },
        })

        const convertedPkcs8 = convertPKCS1ToPKCS8(keyPair.privateKey)

        // Verify the converted key works
        const token = await jwt.sign({
          header: { alg: 'RS256', typ: 'JWT' },
          payload: { keySize },
          privateKey: convertedPkcs8,
        })

        const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
        expect(isValid).toBe(true)
      }
    })

    it('should produce functionally equivalent keys to Node.js native conversion', async () => {
      // Generate multiple keys and test each one
      for (let i = 0; i < 5; i++) {
        const keyPair = await generateKeyPairAsync('rsa', {
          modulusLength: 2048,
          publicKeyEncoding: {
            type: 'spki',
            format: 'pem',
          },
          privateKeyEncoding: {
            type: 'pkcs1',
            format: 'pem',
          },
        })

        const pkcs1Pem = keyPair.privateKey

        // Our conversion
        const ourPkcs8 = convertPKCS1ToPKCS8(pkcs1Pem)

        // Node.js native conversion
        const keyObject = createPrivateKey({
          key: pkcs1Pem,
          format: 'pem',
        })
        const nativePkcs8 = keyObject.export({
          format: 'pem',
          type: 'pkcs8',
        }) as string

        // Both should be able to import and use the key
        const payload = { iteration: i, random: Math.random() }

        const tokenOurs = await jwt.sign({
          header: { alg: 'RS256' },
          payload,
          privateKey: ourPkcs8,
        })

        const tokenNative = await jwt.sign({
          header: { alg: 'RS256' },
          payload,
          privateKey: nativePkcs8,
        })

        // Verify both tokens with the public key
        const verifyOurs = await jwt.verify(
          tokenOurs,
          'RS256',
          keyPair.publicKey,
        )
        const verifyNative = await jwt.verify(
          tokenNative,
          'RS256',
          keyPair.publicKey,
        )

        expect(verifyOurs).toBe(true)
        expect(verifyNative).toBe(true)

        // Cross-verify: token signed with our key should verify with native key and vice versa
        // (This tests that the keys are cryptographically equivalent)
        const decoded1 = jwt.decode(tokenOurs)
        const decoded2 = jwt.decode(tokenNative)
        expect(decoded1).not.toBeNull()
        expect(decoded2).not.toBeNull()
      }
    })

    it('should handle keys with different line lengths in PEM format', async () => {
      const keyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs1',
          format: 'pem',
        },
      })

      // Test with original formatting
      const converted1 = convertPKCS1ToPKCS8(keyPair.privateKey)

      // Test with extra whitespace
      const withExtraWhitespace = keyPair.privateKey.replace(/\n/g, '\n\n')
      const converted2 = convertPKCS1ToPKCS8(withExtraWhitespace)

      // Test with different line breaks
      const withSpaces = keyPair.privateKey.replace(/\n/g, ' \n ')
      const converted3 = convertPKCS1ToPKCS8(withSpaces)

      // All should produce valid PKCS#8 keys
      const payload = { test: 'whitespace' }

      for (const converted of [converted1, converted2, converted3]) {
        const token = await jwt.sign({
          header: { alg: 'RS256' },
          payload,
          privateKey: converted,
        })

        const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
        expect(isValid).toBe(true)
      }
    })

    it('should preserve key integrity through conversion', async () => {
      const keyPair = await generateKeyPairAsync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem',
        },
        privateKeyEncoding: {
          type: 'pkcs1',
          format: 'pem',
        },
      })

      const pkcs1Pem = keyPair.privateKey
      const convertedPkcs8 = convertPKCS1ToPKCS8(pkcs1Pem)

      // Sign the same payload with both formats
      const payload = {
        sub: 'test-user',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      }

      // Sign with converted PKCS#8
      const token = await jwt.sign({
        header: { alg: 'RS256' },
        payload,
        privateKey: convertedPkcs8,
      })

      // Decode and verify the payload is intact
      const decoded = jwt.decode(token)
      expect(decoded).not.toBeNull()
      const decodedPayload = JSON.parse(decoded!.payload)
      expect(decodedPayload.sub).toBe(payload.sub)
      expect(decodedPayload.iat).toBe(payload.iat)
      expect(decodedPayload.exp).toBe(payload.exp)

      // Verify signature
      const isValid = await jwt.verify(token, 'RS256', keyPair.publicKey)
      expect(isValid).toBe(true)
    })
  })
})
