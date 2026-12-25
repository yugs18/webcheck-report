# HTTPS Test Fixtures

These certificates and private keys are used exclusively by the local HTTPS
integration tests for WebCheck Report.

- `ca.crt`: Test certificate authority certificate.
- `server.crt` and `server.key`: Test server certificate and private key
  (SAN `DNS:example.test`).
- `wrong-server.crt` and `wrong-server.key`: Certificate and key used to test
  hostname-verification failure.
- `local.crt` and `local.key`: Self-signed certificate for loopback HTTPS
  tests (SAN `IP:127.0.0.1`, `DNS:localhost`).
- `expired.crt` and `expired.key`: Self-signed certificate whose validity
  window ended in 2020, used to test expired-certificate rejection.

These are test-only credentials. Never reuse them in production or for real
services.

The CA private key is intentionally excluded because the integration tests
do not require it.
