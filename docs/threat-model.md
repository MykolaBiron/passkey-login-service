# Threat model

**Assets:** account access (sessions), the passkey public-key registry, the optional contact email, sign-in history.
**Trust boundaries:** browser ↔ service (TLS), service ↔ Postgres (Cloud SQL connector, IAM + mTLS), CI ↔ GCP (OIDC).
**Out of scope:** a compromised user device or password manager, and the browser's WebAuthn implementation.

| # | Threat (STRIDE) | Attack | Defence | Evidence |
|---|---|---|---|---|
| 1 | Spoofing | Phishing site relays the login | WebAuthn binds every signature to the origin and RP ID; the server accepts only configured origins, with no port or subdomain wildcards | `PasskeyCeremonyTest.phishingOriginIsRejected`, `assertionForAnotherRpIdIsRejected` |
| 2 | Spoofing | Cloned authenticator key | The signature counter must increase; a regression is rejected and recorded as `SIGN_COUNT_INVALID`. Synced passkeys always report 0 and are exempt by spec | `clonedSecurityKeyIsDetectedBySignatureCounter` |
| 3 | Spoofing | Replay of a captured assertion | The challenge is stored server-side, single use, and expires after 2 min | `replayedAssertionIsRejected`, `expiredChallengeIsRejected` |
| 4 | Spoofing | Credential stuffing or password spraying | No passwords exist. User verification (biometric/PIN) is required on every ceremony | `RelyingPartyConfig`, `AuthenticationService` |
| 5 | Spoofing | Session fixation or theft | Session ID rotates at login. Cookie is `__Host-SID`: Secure, HttpOnly, SameSite=Strict, no Domain. 30 min idle timeout. "Sign out everywhere" | `sessionIdRotatesOnLogin`, `SessionCookieTest`, `signOutEverywhereEndsSessionsOnAllDevices` |
| 6 | Tampering | CSRF on state-changing calls | SameSite=Strict, plus a double-submit CSRF token on every non-GET request | `stateChangingRequestsRequireCsrfToken` |
| 7 | Tampering | XSS injecting script | React escaping; CSP `script-src 'self'` with no inline or eval; no third-party scripts | `SecurityHeadersTest` |
| 8 | Tampering | Clickjacking | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | `SecurityHeadersTest` |
| 9 | Repudiation | User disputes a sign-in | Sign-in events (outcome, time, coarse region) are kept 30 days and included in the data export | `DataExportTest` |
| 10 | Info disclosure | Account enumeration | Usernameless login: no endpoint takes an identifier or answers "does this user exist" | API design |
| 11 | Info disclosure | Database leak | The DB holds public keys only (useless to an attacker), a random user handle, and AES-256-GCM-encrypted email bound to the user ID. The key lives in Secret Manager | `EmailCryptoTest`, `optionalEmailIsStoredEncrypted` |
| 12 | Info disclosure | Logs read by operators or leaked | Code never logs PII; a JSON log scrubber masks emails, IPs, IDs and tokens as a second layer | `NoPiiInLogsTest`, `PiiScrubberTest` |
| 13 | Info disclosure | Device fingerprinting by the service | Attestation `none`: we never learn the authenticator model. No IPs, user agents or precise location are stored | `RelyingPartyConfig`, `docs/privacy.md` |
| 14 | Info disclosure | Data kept after the user leaves | Deletion cascades to every user-linked table and revokes all sessions. Login events are purged after 30 days | `DeletionCompletenessTest`, `RetentionServiceTest` |
| 15 | Denial of service | Ceremony or registration flood | Per-client token buckets (keyed by HMAC of IP, never the raw IP) run before session creation. `X-Forwarded-For` spoofing is ignored | `RateLimitTest` |
| 16 | Elevation | Stolen session deletes the account | Deletion requires a fresh passkey assertion (≤ 5 min) | `deletionRequiresARecentPasskeyCheck` |
| 17 | Elevation | Acting on another user's passkeys | Every account operation is scoped to the session's user; foreign IDs return 404 | `cannotTouchAnotherUsersPasskey` |
| 18 | Elevation | Supply chain or CI compromise | Actions pinned by SHA; CodeQL, Trivy (dependencies, image, IaC, secrets) and Dependabot. Keyless deploy via OIDC, restricted to this repo's `main` | `.github/workflows/*`, `infra/gcp/setup.sh` |

## Residual risks and trade-offs

- **No account recovery.** Losing every passkey means losing the account. Email recovery would be the weakest link and would undo the phishing resistance. Mitigation: synced passkeys and adding a second passkey (the UI encourages it).
- **Rate limits are per instance.** With N replicas, a client gets up to N× the limit. A shared Postgres- or Redis-backed bucket would close this at the cost of an extra round trip.
- **The client chooses its region.** It comes from the browser's time zone, so it can be wrong or faked. It only feeds aggregate, differentially private statistics, never a security decision.
- **The deployer holds `roles/run.admin` at project level.** It needs this to make the service public; it could be narrowed with a custom role.
- **Malware on the user's device** can ride an active session. This is out of scope, partly reduced by the idle timeout and step-up for deletion.
