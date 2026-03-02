/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { SignJWT, jwtVerify, importPKCS8, importSPKI } from 'jose'

export interface SignOptions {
  header: Record<string, any>
  payload: Record<string, any>
  privateKey: string
}

export interface JWT {
  decode(
    token: string,
  ): { header: any; payload: string; signature: string } | null
  sign(options: SignOptions): Promise<string>
  verify(
    token: string,
    algorithm: string,
    publicKey: string,
  ): Promise<boolean | null>
}

/**
 * Check if running in Node.js environment (where Buffer is available)
 * @returns true if in Node.js, false if in browser
 */
function isNodeEnvironment(): boolean {
  return typeof Buffer !== 'undefined'
}

/**
 * Base64 decode that works in both Node.js and browser
 */
function base64Decode(base64: string): Uint8Array {
  if (isNodeEnvironment()) {
    return new Uint8Array(Buffer.from(base64, 'base64'))
  } else {
    const binaryString = atob(base64)
    const bytes = new Uint8Array(binaryString.length)
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i)
    }
    return bytes
  }
}

/**
 * Base64 encode that works in both Node.js and browser
 */
function base64Encode(bytes: Uint8Array): string {
  if (isNodeEnvironment()) {
    return Buffer.from(bytes).toString('base64')
  } else {
    let binary = ''
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i])
    }
    return btoa(binary)
  }
}

/**
 * Convert PKCS#1 RSA PRIVATE KEY to PKCS#8 format
 * This wraps the PKCS#1 key with the PKCS#8 structure
 * @internal Exported for testing purposes
 */
export function convertPKCS1ToPKCS8(pkcs1Pem: string): string {
  // Extract the base64 content from PKCS#1 PEM
  const base64 = pkcs1Pem
    .replace('-----BEGIN RSA PRIVATE KEY-----', '')
    .replace('-----END RSA PRIVATE KEY-----', '')
    .replace(/\s/g, '')

  // Decode base64 to get the DER bytes
  const derBytes = base64Decode(base64)

  // PKCS#8 structure for RSA:
  // SEQUENCE {
  //   version INTEGER (0)
  //   algorithm SEQUENCE {
  //     algorithm OBJECT IDENTIFIER (rsaEncryption: 1.2.840.113549.1.1.1)
  //     parameters NULL
  //   }
  //   privateKey OCTET STRING (contains the PKCS#1 DER)
  // }

  // RSA algorithm identifier (1.2.840.113549.1.1.1) with NULL parameters
  const algorithmIdentifier = new Uint8Array([
    0x30,
    0x0d, // SEQUENCE length 13
    0x06,
    0x09, // OID length 9
    0x2a,
    0x86,
    0x48,
    0x86,
    0xf7,
    0x0d,
    0x01,
    0x01,
    0x01, // rsaEncryption OID
    0x05,
    0x00, // NULL
  ])

  // Version (INTEGER 0)
  const version = new Uint8Array([0x02, 0x01, 0x00])

  // Wrap PKCS#1 in OCTET STRING
  const pkcs1Length = derBytes.length
  let lengthBytes: Uint8Array

  if (pkcs1Length < 128) {
    lengthBytes = new Uint8Array([pkcs1Length])
  } else if (pkcs1Length < 256) {
    lengthBytes = new Uint8Array([0x81, pkcs1Length])
  } else {
    lengthBytes = new Uint8Array([
      0x82,
      (pkcs1Length >> 8) & 0xff,
      pkcs1Length & 0xff,
    ])
  }

  const octetStringHeader = new Uint8Array([0x04])
  const octetString = new Uint8Array(
    octetStringHeader.length + lengthBytes.length + derBytes.length,
  )
  octetString.set(octetStringHeader, 0)
  octetString.set(lengthBytes, octetStringHeader.length)
  octetString.set(derBytes, octetStringHeader.length + lengthBytes.length)

  // Build the PKCS#8 structure
  const pkcs8Content = new Uint8Array(
    version.length + algorithmIdentifier.length + octetString.length,
  )
  pkcs8Content.set(version, 0)
  pkcs8Content.set(algorithmIdentifier, version.length)
  pkcs8Content.set(octetString, version.length + algorithmIdentifier.length)

  // Wrap in outer SEQUENCE
  const totalLength = pkcs8Content.length
  let sequenceLengthBytes: Uint8Array

  if (totalLength < 128) {
    sequenceLengthBytes = new Uint8Array([totalLength])
  } else if (totalLength < 256) {
    sequenceLengthBytes = new Uint8Array([0x81, totalLength])
  } else {
    sequenceLengthBytes = new Uint8Array([
      0x82,
      (totalLength >> 8) & 0xff,
      totalLength & 0xff,
    ])
  }

  const sequenceHeader = new Uint8Array([0x30])
  const pkcs8Der = new Uint8Array(
    sequenceHeader.length + sequenceLengthBytes.length + pkcs8Content.length,
  )
  pkcs8Der.set(sequenceHeader, 0)
  pkcs8Der.set(sequenceLengthBytes, sequenceHeader.length)
  pkcs8Der.set(pkcs8Content, sequenceHeader.length + sequenceLengthBytes.length)

  // Convert to PEM format
  const pkcs8Base64 = base64Encode(pkcs8Der)
  const pkcs8Pem =
    '-----BEGIN PRIVATE KEY-----\n' +
    pkcs8Base64.match(/.{1,64}/g)?.join('\n') +
    '\n-----END PRIVATE KEY-----'

  return pkcs8Pem
}

export const jwt: JWT = {
  /**
   * Decode a JWT token without verification
   * @param token JWT token string
   * @returns Decoded token parts or null if invalid
   */
  decode(
    token: string,
  ): { header: any; payload: string; signature: string } | null {
    try {
      const parts = token.split('.')
      if (parts.length < 3) return null
      const [header, payload, signature] = parts

      // Decode base64url - works in both Node.js and browser
      const decodeBase64Url = (str: string) => {
        const base64 = str.replace(/-/g, '+').replace(/_/g, '/')

        // Pad if necessary
        const padded = base64 + '==='.slice((base64.length + 3) % 4)

        if (isNodeEnvironment()) {
          return Buffer.from(padded, 'base64').toString('utf-8')
        } else {
          return decodeURIComponent(
            atob(padded)
              .split('')
              .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
              .join(''),
          )
        }
      }

      return {
        header: JSON.parse(decodeBase64Url(header)),
        payload: decodeBase64Url(payload),
        signature,
      }
    } catch {
      return null
    }
  },

  /**
   * Sign a JWT token
   * @param options Sign options including header, payload, and private key
   * @returns Signed JWT token
   */
  async sign(options: SignOptions): Promise<string> {
    const { header, payload, privateKey } = options

    const algorithm = header.alg || 'RS256'
    let keyToUse = privateKey

    if (privateKey.includes('BEGIN RSA PRIVATE KEY')) {
      keyToUse = convertPKCS1ToPKCS8(privateKey)
    }

    // Import the private key (now guaranteed to be PKCS#8)
    const key = await importPKCS8(keyToUse, algorithm)

    const jwt = new SignJWT(payload).setProtectedHeader({
      ...header,
      alg: algorithm,
    })

    return await jwt.sign(key)
  },

  /**
   * Verify a JWT token
   * @param token JWT token to verify
   * @param algorithm Algorithm to use (e.g., 'RS256')
   * @param publicKey Public key in PEM format
   * @returns true if valid, false if invalid, null on error
   */
  async verify(
    token: string,
    algorithm: string,
    publicKey: string,
  ): Promise<boolean | null> {
    try {
      // Import the public key
      const key = await importSPKI(publicKey, algorithm)

      // Verify the token
      await jwtVerify(token, key, {
        algorithms: [algorithm],
      })

      return true
    } catch (error) {
      // If verification fails, return false (not null)
      // Only return null for unexpected errors
      if (error instanceof Error) {
        // JWTVerifyError means the token is invalid but parsing worked
        return false
      }
      return null
    }
  },
}
