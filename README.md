# Passkey Login Service

[![CI](https://github.com/MykolaBiron/passkey-login-service/actions/workflows/ci.yml/badge.svg)](https://github.com/MykolaBiron/passkey-login-service/actions/workflows/ci.yml)
[![Security](https://github.com/MykolaBiron/passkey-login-service/actions/workflows/security.yml/badge.svg)](https://github.com/MykolaBiron/passkey-login-service/actions/workflows/security.yml)

A privacy-first, passwordless authentication backend. Users sign up and sign in with **passkeys (WebAuthn)** only: no passwords and no usernames. The service stores the minimum needed to authenticate someone, deletes the rest on a schedule, and proves both with tests.

**Stack:** Java 25 · Spring Boot 4.2 · Spring Security 7 · Yubico `java-webauthn-server` · PostgreSQL 17 · React + Vite · Docker · GitHub Actions · Google Cloud Run + Cloud SQL

## Architecture

```mermaid
flowchart LR
    subgraph Browser
        SPA["React SPA<br/>navigator.credentials"]
        AUTH[("Platform authenticator /<br/>password manager")]
        SPA <--> AUTH
    end

    subgraph Service["Spring Boot service (stateless replicas)"]
        RL["Rate limiter<br/>(HMAC of client IP)"]
        SEC["Spring Security<br/>CSRF · CSP · __Host- cookie"]
        WA["WebAuthn ceremonies<br/>Yubico RelyingParty"]
        ACC["Account · Export · Deletion"]
        RET["Retention job<br/>(ShedLock / Cloud Run Job)"]
        LOG["JSON logs + PII scrubber"]
        RL --> SEC --> WA & ACC
    end

    DB[("PostgreSQL<br/>users · passkeys · login events · sessions")]
    SM["Secret Manager<br/>email key · DB password"]

    SPA -- "same origin, HTTPS" --> RL
    WA & ACC & RET --> DB
    Service -. reads .-> SM
```

The React app is served by Spring Boot from the **same origin** as the API, so every passkey is bound to exactly one WebAuthn origin and no CORS is needed. Sessions live in Postgres (Spring Session JDBC), so replicas are interchangeable and "sign out everywhere" means deleting every row for one principal.

## Features

- **Passkey sign-up and sign-in.** Discoverable credentials allow usernameless sign-in, and user verification is required.
- **Several passkeys per account.** You can list, rename and remove them; the last one can't be removed. When you add a passkey, `excludeCredentials` stops the same device registering twice.
- **Sign out everywhere** ends every session on every device.
- **Account deletion that really deletes.** It cascades through every user-linked table and revokes all sessions. It requires a fresh passkey check (step-up within the last 5 minutes).
- **GDPR data export** (`GET /api/account/export`): everything stored about the user, as JSON.
- **Automatic retention.** Sign-in events are deleted after 30 days and expired sessions daily.
- **Security hardening.** Rate limiting, a strict CSP, HSTS, CSRF protection, `__Host-` session cookies, signature-counter clone detection, and origin and RP ID checks.

## Privacy by design: what is stored and why

| Data | Stored? | Why / how |
|---|---|---|
| Password | **Never** | Passkeys only. There's nothing to phish, reuse or leak. |
| Username or real name | **Never** | Sign-in is usernameless. The name shown in your password manager is sent to your authenticator during sign-up and never saved by the server. |
| User ID | Random UUID plus a random 32-byte WebAuthn user handle | Pseudonymous; neither means anything outside this service. |
| Passkey public key, signature counter, transports | Yes | Needed to verify signatures and detect cloned keys. Public keys are useless to an attacker. |
| Authenticator model (attestation) | **Never** | Attestation is `none`, so the service can't fingerprint your device. |
| Provider AAGUID | Yes | Only to suggest a friendly passkey name such as "Google Password Manager" or "Windows Hello". |
| Email | Optional | AES-256-GCM encrypted, with the user ID as associated data, so a ciphertext copied to another row won't decrypt. The key is in Secret Manager. Removable at any time. |
| Sign-in events | 30 days, then deleted | Outcome, timestamp and a **coarse region** only (`Europe`, from the browser's time-zone area). |
| IP address, user agent | **Never** | The rate limiter keys clients by an HMAC of the IP under a per-process random key, held in memory only. |
| "Last used" | Date only | Day granularity: enough for the UI, too coarse for tracking. |

Logs follow the same rules. The code never logs personal data, and a JSON log scrubber masks emails, IPs, IDs and tokens as a second line of defence. Both are tested (see [Testing](#testing)).

## Security

The full analysis is in **[docs/threat-model.md](docs/threat-model.md)**: 18 threats in a STRIDE table, each linked to the test or file that enforces its defence, plus the residual risks. Highlights:

- **Phishing resistance:** signatures are bound to the configured origin and RP ID, with no port or subdomain wildcards.
- **Replay protection:** challenges are stored server-side, single use, and expire after 2 minutes.
- **Clone detection:** a signature counter that goes backwards is rejected and recorded as `SIGN_COUNT_INVALID`. Synced passkeys always report 0, as the spec allows, and keep working.
- **Sessions:** the `__Host-SID` cookie is Secure, HttpOnly, SameSite=Strict and has no Domain. The session ID rotates at login, with a 30-minute idle timeout.
- **Browser hardening:** CSP `script-src 'self'` with no inline code, `frame-ancestors 'none'`, HSTS, and a Permissions-Policy that limits passkey access to this site.
- **Rate limiting:** token buckets per client for passkey ceremonies, data export and the general API. Client IPs come from Tomcat's `RemoteIpValve`, so prepending fake `X-Forwarded-For` entries doesn't escape the limit.
- **Supply chain:** GitHub Actions pinned by commit SHA, CodeQL, Trivy (dependencies, secrets, IaC and the container image), and Dependabot.

## Design decisions and trade-offs

| Decision | Alternative | Why |
|---|---|---|
| Yubico `java-webauthn-server` | Spring Security's built-in WebAuthn (webauthn4j) | Explicit control over each ceremony step. For example, the service enforces the signature counter itself so a clone attempt gets its own outcome, metric and event. |
| Usernameless sign-in (discoverable credentials) | Username first, then passkey | No username to store and no account enumeration. The cost: it needs authenticators that support resident keys, which all modern passkey providers do. |
| No account recovery via email | Magic-link recovery | Recovery would become the weakest link and undo the phishing resistance. The mitigation is synced passkeys and encouraging a second passkey. |
| Sessions in Postgres | JWTs or Redis | Server-side sessions can be revoked instantly (sign out everywhere, deletion) and need no extra infrastructure. |
| Rate limits held in memory per instance | Shared Redis or Postgres buckets | Simple and fast; with N replicas a client gets up to N× the limit. This is documented as a residual risk. |
| Retention as a Cloud Run **Job** on GCP | `@Scheduled` only | Cloud Run scales to zero, so in-process cron is unreliable. The same code runs on a ShedLock-guarded schedule locally and as a run-once `job` profile in the cloud. |
| Native browser WebAuthn JSON helpers | `@github/webauthn-json` | That library is deprecated in favour of `PublicKeyCredential.parse*OptionsFromJSON` and `toJSON()`. |
| Region from the browser's time zone | IP geolocation | No IP is ever processed for analytics. The value is client-chosen, so it only feeds aggregate statistics, never security decisions. |

## Running locally

**Requirements:** Docker. To build and test outside Docker you also need JDK 25 and Node 24.

```bash
docker compose up --build        # app on http://localhost:8080, Postgres on :5433
```

Open http://localhost:8080 in a current Chrome, Edge, Firefox or Safari and create an account with Windows Hello, Touch ID, your phone or a security key. The Compose file contains a **demo-only** email encryption key.

**Development with hot reload:**

```bash
docker compose up -d postgres
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev   # API on :8080
cd frontend && npm ci && npm run dev                     # UI on :5173 (proxies /api)
```

**Configuration** (environment variables):

| Variable | Purpose | Default |
|---|---|---|
| `DB_URL`, `DB_USER`, `DB_PASSWORD` | PostgreSQL connection | local Compose database |
| `RP_ID` | WebAuthn relying party ID (your domain) | `localhost` |
| `RP_ORIGINS` | Allowed origins, comma-separated | `http://localhost:8080` |
| `EMAIL_ENC_KEY` | 32-byte base64 AES key; **required**, no default outside `dev` and tests | none |

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/session` | none | Signed-in state; also issues the CSRF cookie |
| `POST` | `/api/webauthn/register/options` · `/verify` | none / session | Create an account, or add a passkey when signed in |
| `POST` | `/api/webauthn/login/options` · `/verify` | none | Usernameless sign-in; also the step-up check |
| `GET` | `/api/account` | session | Account overview and passkeys |
| `PUT` | `/api/account/email` | session | Set or remove the optional email |
| `PATCH` / `DELETE` | `/api/account/passkeys/{id}` | session | Rename or remove a passkey |
| `POST` | `/api/account/signout-all` | session | End all sessions on all devices |
| `GET` | `/api/account/export` | session | GDPR data export |
| `DELETE` | `/api/account` | session + step-up | Delete the account and all linked data |
| `POST` | `/api/auth/logout` | session | Sign out this device |

All state-changing requests need the `X-XSRF-TOKEN` header. Expected errors are RFC 9457 problem details with a stable `code` field (for example `ceremony_expired`, `step_up_required` or `rate_limited`).

## Testing

```bash
./mvnw verify     # 37 tests; needs Docker for Testcontainers
```

The integration tests run the **whole application against real PostgreSQL** (Testcontainers) through MockMvc. A test client keeps cookies and CSRF tokens the way a browser does. Passkeys come from a [`SoftwareAuthenticator`](src/test/java/com/passkeylogin/support/SoftwareAuthenticator.java) that builds real CBOR attestation objects and ECDSA P-256 assertions in the same JSON format browsers produce, so every request goes through the library's full verification, not a mock.

Notable tests:

- **[`PasskeyCeremonyTest`](src/test/java/com/passkeylogin/webauthn/PasskeyCeremonyTest.java)**: sign-up, usernameless sign-in, session rotation, phishing origin, wrong RP ID, replayed and expired challenges, a cloned security key, synced passkeys, and CSRF enforcement.
- **[`DeletionCompletenessTest`](src/test/java/com/passkeylogin/account/DeletionCompletenessTest.java)**: after an account is deleted, it **finds every table with a `user_id` column from `information_schema`** and asserts no rows remain. A table added by a future migration is checked automatically.
- **[`NoPiiInLogsTest`](src/test/java/com/passkeylogin/observability/NoPiiInLogsTest.java)**: runs a full lifecycle at DEBUG level (sign-up with email, sign-in, rename, export, phishing and clone attempts, deletion) and asserts that no log event contains an email, IP, user ID, user handle, credential ID, nickname or session ID. A deliberately planted leak was confirmed to fail it.
- **[`RateLimitTest`](src/test/java/com/passkeylogin/security/RateLimitTest.java)**, **[`SecurityHeadersTest`](src/test/java/com/passkeylogin/security/SecurityHeadersTest.java)**, **[`RetentionServiceTest`](src/test/java/com/passkeylogin/privacy/RetentionServiceTest.java)**, **[`DataExportTest`](src/test/java/com/passkeylogin/privacy/DataExportTest.java)**, **[`EmailCryptoTest`](src/test/java/com/passkeylogin/privacy/EmailCryptoTest.java)**.

## CI/CD and deployment

| Workflow | Runs | What it does |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | every push and PR | Frontend lint and build; backend `./mvnw verify` |
| [`security.yml`](.github/workflows/security.yml) | push, PR, weekly | CodeQL (Java, TypeScript); Trivy on the repo and the built image, failing on fixable HIGH or CRITICAL issues |
| [`deploy.yml`](.github/workflows/deploy.yml) | after CI passes on `main` | Builds and pushes to Artifact Registry, deploys the Cloud Run service and the retention Cloud Run Job, then runs a smoke test |

The deploy is **keyless**: GitHub's OIDC token is exchanged through Workload Identity Federation, restricted to this repository's `main` branch. The container image is multi-stage, runs as a non-root user and uses Spring Boot's layered jar. The app reaches Cloud SQL through the Cloud SQL connector (IAM plus mTLS), with no open database port. [`infra/gcp/setup.sh`](infra/gcp/setup.sh) creates every GCP resource with least-privilege service accounts and prints the repository variables the workflow needs.

## Project layout

```
src/main/java/com/passkeylogin/
  webauthn/       registration and authentication ceremonies, relying-party config
  account/        account management, sessions, deletion
  privacy/        email encryption, data export, retention
  security/       Spring Security, session cookie, rate limiting
  observability/  JSON log PII scrubber
  jobs/           scheduled and run-once jobs
src/main/resources/db/migration/   Flyway schema
frontend/         React + Vite SPA
infra/gcp/        GCP bootstrap script
docs/             threat model
```

## Roadmap

- [x] Passkey sign-up and sign-in, several passkeys, sign out everywhere, step-up deletion
- [x] Data minimisation, encrypted email, GDPR export, 30-day retention, PII-free logs (tested)
- [x] Rate limiting, CSP and security headers, threat model
- [x] Container image, CI, CodeQL and Trivy, keyless Cloud Run pipeline
- [ ] Live demo on Cloud Run
- [ ] Prometheus metrics, Grafana dashboard, two SLOs (sign-in success ≥ 99.5%, p95 latency < 300 ms) with multi-window burn-rate alerts
- [ ] k6 load test, chaos test (database outage and killing a replica) and a postmortem
- [ ] Differentially private usage statistics (daily sign-ins per region) with Google's differential-privacy library
- [ ] Playwright end-to-end test with a virtual authenticator, and a demo GIF
