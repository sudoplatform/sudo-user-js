/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Mock jose for Jest tests using our node-jwt implementation
import { createSign, createVerify } from 'crypto'

export async function importPKCS8(
  pem: string,
  _algorithm: string,
): Promise<string> {
  return pem
}

export async function importSPKI(
  pem: string,
  _algorithm: string,
): Promise<string> {
  return pem
}

export class SignJWT {
  private payload: Record<string, any>
  private protectedHeader: Record<string, any> = {}

  constructor(payload: Record<string, any>) {
    this.payload = payload
  }

  setProtectedHeader(header: Record<string, any>): this {
    this.protectedHeader = header
    return this
  }

  async sign(privateKey: string): Promise<string> {
    const header = this.protectedHeader
    const payload = this.payload
    const algorithm = header.alg || 'RS256'

    // Encode header and payload
    const encodedHeader = Buffer.from(JSON.stringify(header)).toString(
      'base64url',
    )
    const encodedPayload = Buffer.from(JSON.stringify(payload)).toString(
      'base64url',
    )
    const signingInput = `${encodedHeader}.${encodedPayload}`

    // Sign using Node.js crypto
    const algorithmMap: Record<string, string> = {
      RS256: 'RSA-SHA256',
      RS384: 'RSA-SHA384',
      RS512: 'RSA-SHA512',
    }

    const sign = createSign(algorithmMap[algorithm] || 'RSA-SHA256')
    sign.update(signingInput)
    sign.end()
    const signature = sign.sign(privateKey, 'base64url')

    return `${signingInput}.${signature}`
  }
}

export async function jwtVerify(
  token: string,
  publicKey: string,
  options?: { algorithms?: string[] },
): Promise<{ payload: Record<string, any> }> {
  const parts = token.split('.')
  if (parts.length !== 3) {
    throw new Error('Invalid token format')
  }

  const [header, payload, signature] = parts

  // Decode header to get algorithm
  const decodedHeader = JSON.parse(
    Buffer.from(header, 'base64url').toString('utf-8'),
  )
  const algorithm = decodedHeader.alg || 'RS256'

  // Verify algorithm matches if specified
  if (options?.algorithms && !options.algorithms.includes(algorithm)) {
    throw new Error('Algorithm not allowed')
  }

  // Verify signature using Node.js crypto
  const algorithmMap: Record<string, string> = {
    RS256: 'RSA-SHA256',
    RS384: 'RSA-SHA384',
    RS512: 'RSA-SHA512',
  }

  const verify = createVerify(algorithmMap[algorithm] || 'RSA-SHA256')
  verify.update(`${header}.${payload}`)
  verify.end()

  const isValid = verify.verify(publicKey, signature, 'base64url')

  if (!isValid) {
    throw new Error('Signature verification failed')
  }

  // Decode and return payload
  const decodedPayload = JSON.parse(
    Buffer.from(payload, 'base64url').toString('utf-8'),
  )
  return { payload: decodedPayload }
}
