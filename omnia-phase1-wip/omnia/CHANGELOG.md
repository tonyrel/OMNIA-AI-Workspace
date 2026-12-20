# Changelog

All notable changes to OMNIA AI Workspace. Entries say what was **verified** and what was **not**.

## [Unreleased] - Phase 1 (Foundation) - in progress

### Added (verified by automated tests, run on Linux / Python 3.12.3)
- `app/core/crypto.py`: AES-256-GCM secret envelope (`v1:<key_id>:<nonce>:<ct>`), HKDF purpose subkeys,
  associated-data binding (purpose, row context, key id), key-ring rotation, master key file store
  (exclusive create, 0600, refuses world-readable), passphrase-protected key export/import (scrypt + AES-GCM).
- `app/core/totp.py`: RFC 6238 TOTP (stdlib only) incl. replay rejection and time window, otpauth URI,
  recovery-code generation and normalization. Matches RFC 4226 and RFC 6238 test vectors (SHA1/256/512).
- `app/core/hashchain.py`: tamper-evident audit hash chain (seal + verify).
- `app/core/redaction.py`: secret redaction for logs (provider key shapes, bearer tokens, key=value, registered literals).
- `app/core/datadir.py`: refuses data folders inside OneDrive / Google Drive / Dropbox / iCloud style folders.
- 50 unit tests in `tests/unit/` (standard-library `unittest`).

### Added but NOT tested
- Windows DPAPI wrapping of the master key (`_dpapi` in `crypto.py`). Windows-only code; needs a run on Windows 11.

### Not started yet
Steps 1.1 (dependency lock), 1.2 (config/app factory), 1.3 (database + Alembic), 1.5 (authentication),
1.6 (CSRF/headers), 1.7 (TOTP endpoints), 1.8 (audit table + SSE), 1.9 (CLI), 1.10 (UI), 1.11 (Windows scripts), 1.12 (docs).
Blocker: the build environment has no network access, so FastAPI, SQLAlchemy, Alembic, argon2-cffi and pytest cannot be installed there.
