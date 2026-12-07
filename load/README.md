# Load test

[`k6/login.js`](k6/login.js) drives the **real** passkey sign-in, with no test endpoint and no bypass:

1. **Setup:** registers `USERS` accounts through the public API. Keys come from WebCrypto (P-256), and the attestation object is built with a minimal CBOR encoder ([`k6/webauthn.js`](k6/webauthn.js)).
2. **Each iteration:** `GET /api/session` (CSRF cookie), `POST /login/options`, then signs the challenge exactly as an authenticator would (DER-encoded ECDSA over `authenticatorData || SHA-256(clientDataJSON)`), `POST /login/verify`, and finally signs out.

The k6 thresholds are the SLOs, measured from the client's side: sign-in success ≥ 99.5% and p95 verify latency < 300 ms.

```bash
docker compose up -d --build                 # the stack: 2 replicas, Caddy, Prometheus, Grafana
load/run.sh                                  # 20 sign-ins/s for 5 min (RATE, DURATION, USERS, RESULT_NAME)
```

Watch it live on the Grafana dashboard at http://localhost:3000. Results land in `load/results/<RESULT_NAME>.json`.

**Why the rate limits are raised:** every k6 request comes from one address, so the per-client limits (30 sign-in ceremonies a minute) would stop the test almost immediately. `run.sh` raises them only for the app containers it starts. [`../src/test/java/com/passkeylogin/security/RateLimitTest.java`](../src/test/java/com/passkeylogin/security/RateLimitTest.java) covers the limiter itself.
