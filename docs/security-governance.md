# Security and governance policy

## Repository boundary

Tracked files are sanitized demonstration material. Live credentials, private
keys, tokens, customer data and operational config must never be committed.
Use the ignored `ai_module/config.yaml` or an external secret manager for the
active lab. The dashboard remains loopback-only and single-operator until an
authenticated deployment has its own security review.

Historical references to shared lab credentials have been removed from current
tracked docs. The operator must rotate or revoke any credential that may have
appeared in earlier Git history before distributing the repository. Rewriting
published Git history is an owner-approved operation and is deliberately not
performed by this project automatically.

## Automated controls

- `scripts/check_tracked_secrets.py` scans tracked configuration and
  documentation; the pre-commit hook scans staged blobs and CI scans the full
  checkout.
- `ai_module/requirements.txt` pins direct runtime dependencies. `pylock.toml`
  is a hash-bearing Python 3.12/Windows resolution snapshot; generate a new
  platform-specific lock whenever Python, platform or dependency inputs change.
- `scripts/audit_dependencies.py` runs `pip-audit` and only accepts documented,
  expiring exceptions in `ai_module/pip-audit-allowlist.json`. CI creates a
  CycloneDX SBOM artifact from the same requirements.
- GitHub Actions are pinned by commit SHA and run with read-only repository
  permissions.

## Product claims

Automated tests can prove contract behavior, not SOC semantic quality. Human
two-reviewer scoring, adjudication and analyst-only versus AI-assist timing
remain required before claiming that the model or RAG improves triage. See
`docs/improvement-plan.md` for the remaining evaluation protocol and release
gates.

## Optional transport headers

The dashboard emits a least-privilege `Permissions-Policy` by default. It
denies sensor, capture, hardware and payment capabilities that this local
dashboard does not use: accelerometer, Bluetooth, camera, display capture,
geolocation, gyroscope, HID, magnetometer, microphone, payment, screen wake
lock, serial and USB. An owner can set
`dashboard.security_headers.permissions_policy` to an approved one-line
literal override, or to `null` to disable the header explicitly.

`dashboard.security_headers.hsts` is opt-in and is emitted only for a request
Flask identifies as HTTPS. The app remains a loopback-only Waitress process;
terminate TLS in a local reverse proxy and set
`dashboard.trust_proxy_headers: true` only when that proxy is the sole path to
the listener. Otherwise forwarded scheme headers are ignored. HSTS is never
sent on HTTP and cannot substitute for TLS termination or HTTP redirect policy.
Use a certificate trusted by the browser (or a locally trusted development CA),
redirect public HTTP traffic at the proxy, then set HSTS only after HTTPS is
working. This application currently sets no cookies, so Secure-cookie is N/A;
any future session cookie must use `Secure`, `HttpOnly`, and an appropriate
`SameSite` value. Header values must be a non-empty single line; CR/LF and
overlong values are rejected at startup.

## Remote and mobile access to `/approvals`

The dashboard and `/approvals` web approval interface MUST remain bound to
loopback (`dashboard.host: 127.0.0.1`, port `8765`) in default and repository
configs. Never expose Waitress directly on `0.0.0.0` or via an unauthenticated
public tunnel just to make approval links reachable from mobile devices.

When mobile or remote operator access to `/approvals` is required:

1. Terminate TLS in a local reverse proxy (or private WireGuard/VPN + local TLS
   proxy such as Nginx/Caddy) that is the sole path able to reach `127.0.0.1:8765`,
   and enforce independent proxy authentication or client mTLS at the edge.
2. Enable `operator_auth.enabled: true` with a scrypt/pbkdf2 hash injected via
   `operator_auth.bootstrap_operator.password_hash_env` (never stored in Git),
   and keep `remediation.enabled` explicitly controlled.
3. Configure `dashboard.trust_proxy_headers: true`, add the exact HTTPS proxy
   origin to `dashboard.cors_allowed_origins`, and configure
   `dashboard.security_headers.hsts` so session cookies carry `Secure`,
   `HttpOnly`, and `SameSite=Strict`.
4. All `/api/*` endpoints remain protected by `HttpOnly` session cookies,
   server-side RBAC, `X-CSRF-Token`, `Host`/`Origin` validation, and server-side
   step-up `reauth` policy; `GET /approvals` serves only the static shell and
   never consumes approval challenges.
