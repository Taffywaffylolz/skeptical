# Skeptical

Native Windows optimisation suite: Rust, Slint, and a separate Axum/PostgreSQL
account service. No web frontend, Electron, Tauri, or JavaScript.

## Requirements

- Windows 10/11, Visual Studio Build Tools with the MSVC C++ workload.
- Rust stable (MSVC toolchain).
- PostgreSQL 14+ for accounts. None is bundled.

## Desktop application

```powershell
cargo build -p skeptical --release
.\target\release\skeptical.exe
```

Debug builds keep a console for logs. Release builds use the Windows subsystem.
The window is a custom frameless 1360x800 workspace, centred on the usable
desktop and scaled per monitor.

Logs: `%APPDATA%\Skeptical\logs`
Backups: `%APPDATA%\Skeptical\backups`
Preferences: `%APPDATA%\Skeptical\settings.json`
Session: `%APPDATA%\Skeptical\session.bin` (DPAPI-protected)

The authentication URL defaults to `https://localhost:8443`. Override it with
the `SKEPTICAL_AUTH_URL` environment variable or
`%APPDATA%\Skeptical\auth_url.txt`. For local development only,
`SKEPTICAL_AUTH_INSECURE=1` disables certificate verification.

## Account service

```powershell
cd auth-server
copy .env.example .env   # then set DATABASE_URL and TLS/SMTP values
cargo run --release
```

### Free hosting (Render + Neon)

This is a no-card free setup. It is not production-grade: Render's free web
service sleeps after 15 idle minutes, and Neon's free plan has limited compute.
Neon's free plan includes 0.5 GB storage and 100 compute hours per month.

1. Push this project to a GitHub repository.
2. In Render, create a new Blueprint from that repository. `render.yaml`
   creates one free web service. Set `DATABASE_URL` and `SKEPTICAL_PUBLIC_URL`
   when prompted.
3. In Neon, create a free project and copy the **direct** connection string
   (the host without `-pooler`). Use `sslmode=verify-full`. Migrations run on
   startup, and Neon recommends a direct connection for migrations.
4. Set `SKEPTICAL_PUBLIC_URL` to `https://<service>.onrender.com`. The server
   also falls back to Render's `RENDER_EXTERNAL_URL`.
5. Deploy. Set the desktop auth URL to the Render URL in
   `%APPDATA%\Skeptical\auth_url.txt`, then rebuild the desktop app.

Do not use Render's free PostgreSQL database: it expires 30 days after
creation. Neon's free database does not expire. Render and Neon do not require
a card. The service sets `SKEPTICAL_PROXY_IP_HEADER=true-client-ip`, so rate
limits use the real client address from Render's proxy headers.

Render free web services sleep after 15 idle minutes. The first request can take
about a minute while the service wakes. The desktop client waits up to 90
seconds for that reason. Password reset email needs the `SMTP_*` variables. Until
they are set, `/v1/auth/forgot` returns a clear "not configured" error.

Migrations in `auth-server/migrations` run automatically on start. Endpoints:
`/healthz`, `/v1/auth/register`, `/v1/auth/login`, `/v1/auth/logout`,
`/v1/auth/session`, `/v1/auth/password`, `/v1/auth/account`, `/v1/auth/forgot`,
`/v1/auth/reset`.

Passwords are hashed with Argon2id. Emails are normalised and unique in
PostgreSQL. Sessions are opaque 256-bit tokens; only SHA-256 token hashes are
stored. Password hashes never leave the server. Use `SKEPTICAL_TLS_CERT` and
`SKEPTICAL_TLS_KEY` for direct TLS, or terminate TLS at a reverse proxy.

## Tweak engine

Every curated tweak has a detection, apply, verification and rollback path.
Changes are backed up before they are applied, and the UI only reports success
after reading the resulting value back. The catalogue contains 306 curated
operations (130 registry, 176 non-registry). This is below the 2,000-entry
specification target; the catalogue is deliberately limited to operations that
can be individually justified and verified rather than padded with renamed
duplicates.

Non-registry operations use Service Control Manager, Task Scheduler, `powercfg`,
`SystemParametersInfo`, DISM optional features, and Windows capabilities.

Skeptical never disables Defender, Firewall, UAC, SmartScreen, Secure Boot, or
TPM, and it does not include RAM cleaners or invented FPS claims.

## Tests

```powershell
cargo test -p skeptical-core
cargo test -p skeptical
cargo test -p skeptical-auth
```

The authentication server uses SQLx's Rustls backend, so Neon's TLS connection
works without a system OpenSSL client library. The Docker image still installs
OpenSSL because the optional SMTP client uses native TLS.

The desktop tests cover validation, DPAPI round-trips and session expiry. Core
tests cover registry validation, catalogue uniqueness and limits, backup
round-trips, rollback rules and monitoring history. Authentication tests cover
email normalisation, password rules, Argon2id handling and token hashing.
Database-backed registration/login flows require PostgreSQL and cannot run in
this workspace without it.
