/*
 * Copyright © 2026 Anonyome Labs, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { SignOptions } from './jwt'
import { v4 } from 'uuid'

export function getSignOptions({
  aud,
  sub,
  iss,
  keyId,
  privateKey,
  attributes,
}: {
  aud: string
  sub: string
  iss: string
  keyId: string
  privateKey: string
  attributes?: Record<string, any>
}): SignOptions {
  const now = Math.floor(Date.now() / 1000)
  const signOptions: SignOptions = {
    header: { alg: 'RS256', kid: keyId },
    payload: {
      aud,
      sub,
      iss,
      jti: v4(),
      exp: now + 60,
      iat: now,
      nbf: now,
    },
    privateKey,
  }

  if (attributes) {
    for (const [key, value] of Object.entries(attributes)) {
      signOptions.payload[key] = value
    }
  }

  return signOptions
}
