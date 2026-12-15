# Changelog

## 1.0.0

- Short-lived JWT access tokens signed with EdDSA, HS256 or RS256.
- Opaque one-time refresh tokens with rotation and reuse detection.
- Session revocation and signing key rotation.
- `jwt-keygen` CLI and a contract test suite for session stores.
- Sessions track `lastUsedAt` and the expiry of the current refresh token; expired sessions are not listed or revoked.
- `revokeSessionForSubject()` revokes a session only for its owner.
- `refresh()` takes custom claims from a callback that runs after the token is verified.
- Access tokens never outlive their session and never exceed `maxTokenLength`.
- `KeySet` checks at startup that the active signing key and its verification key are a pair.
