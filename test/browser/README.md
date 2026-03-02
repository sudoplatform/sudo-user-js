# Browser JWT Tests

This directory contains tests for the JWT implementation in browser environments using the jose library.

**Implementation:** The project uses the `jose` library for JWT operations, which works seamlessly in both Node.js and browser environments.

## 🚀 Quick Start

### 1. Automated Browser Tests (Recommended)

```bash
yarn browser-test
```

This runs Jest tests in a simulated browser environment (jsdom) and tests:
- JWT decode, sign, and verify operations
- Error handling and edge cases
- Key generation and validation
- Algorithm support (RS256, RS384, RS512)

Expected output:
```
PASS test/browser/jwt.spec.ts
  ✓ 5 tests passed
```

### 2. Run All Tests

```bash
# Run all tests: unit + integration + browser
yarn smoketest
```

### 3. Manual Browser Test (Visual Verification)

```bash
# 1. Build the project
yarn build

# 2. Open test file in browser
open test/browser/test-browser-simple.html  # macOS
# or just double-click the file

# 3. Check the page - should show all green checkmarks
```

### 4. Full Manual Test Suite

```bash
# 1. Build the project
yarn build

# 2. Open test file in browser
open test/browser/browser-test.html

# 3. Click "Run Tests" button
```

## 📝 Test Files

### Automated Tests
- **`jwt.spec.ts`**: Jest tests for JWT implementation
  - Uses jsdom environment to simulate browser
  - Tests decode, sign, and verify operations
  - Uses jose library (same as production code)
  - 5 comprehensive test cases

### Manual/Visual Tests
- **`test-browser-simple.html`**: Simple browser test page
  - Quick visual verification
  - Tests basic JWT operations
  - Open directly in browser
  - Shows green checkmarks on success

- **`browser-test.html`**: Full browser test suite
  - Comprehensive test coverage
  - Interactive test runner
  - Open directly in browser
  - Detailed test results

## 🧪 What's Tested

### Automated Tests (jwt.spec.ts)
- ✅ JWT decoding
- ✅ JWT signing with jose
- ✅ JWT verification with jose
- ✅ Invalid token handling
- ✅ Tampered token detection
- ✅ Wrong key detection
- ✅ Algorithm support (RS256, RS384, RS512)
- ✅ Error handling

### Manual Tests (HTML files)
- ✅ Real browser environment
- ✅ Visual feedback
- ✅ Key generation with Web Crypto API
- ✅ End-to-end JWT flow
- ✅ Interactive testing

## 🔧 Implementation Details

### Unified JWT Implementation

The project uses a single JWT implementation powered by the `jose` library:

```typescript
import { jwt } from './utils/jwt'
// Works in both Node.js and browser!
```

The `jose` library automatically handles platform differences:
- **Node.js**: Uses Node.js crypto APIs
- **Browser**: Uses Web Crypto API
- **Same API**: Identical interface in both environments

### Why jose?

- ✅ Cross-platform by design
- ✅ Standards-compliant (JOSE spec)
- ✅ Well-maintained and battle-tested
- ✅ Handles all crypto complexity internally
- ✅ Supports all major algorithms
- ✅ Works in modern browsers without polyfills

## 🔄 How It Works

The jose library provides a unified API that works everywhere:

```typescript
// Same code works in Node.js and browser
import { SignJWT, jwtVerify } from 'jose'

// Sign
const jwt = await new SignJWT(payload)
  .setProtectedHeader({ alg: 'RS256' })
  .sign(privateKey)

// Verify
const { payload } = await jwtVerify(jwt, publicKey)
```

## 🐛 Troubleshooting

### Tests fail in jsdom
The automated tests use the jose library with mocked crypto operations. If tests fail:
1. Make sure `jest-environment-jsdom` is installed
2. Check that the jose mock is loaded correctly (`test/__mocks__/jose.ts`)
3. Verify Node.js version is 22+ (for crypto support)

### Browser test shows blank page
1. Check browser console for errors
2. Make sure you built the project first: `yarn build`
3. Try serving with a local server instead of file://
4. Ensure you're using a modern browser (Chrome, Firefox, Safari, Edge)

### "Cannot import outside a module" error
Make sure your HTML file uses `<script type="module">` when importing ES modules.

### Key format errors
- Use PKCS8 format for private keys (starts with `-----BEGIN PRIVATE KEY-----`)
- Use SPKI format for public keys (starts with `-----BEGIN PUBLIC KEY-----`)
- jose handles key import automatically

### Web Crypto API not available
- Web Crypto API requires HTTPS in production (or localhost for testing)
- Modern browsers support Web Crypto API natively
- jose handles the Web Crypto API calls internally

## 💡 Tips

- The browser tests require a modern browser (Chrome 60+, Firefox 57+, Safari 11+, Edge 79+)
- Web Crypto API requires HTTPS in production (or localhost for testing)
- All JWT operations are async (return Promises)
- Keys should be PKCS8/SPKI format for best compatibility
- Run `yarn browser-test --watch` for development
- jose library is ~15KB gzipped - worth it for the reliability


## 📚 Additional Resources

- [jose library documentation](https://github.com/panva/jose)
- [Web Crypto API documentation](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
- [JWT specification](https://tools.ietf.org/html/rfc7519)
- [JOSE specification](https://datatracker.ietf.org/wg/jose/documents/)
