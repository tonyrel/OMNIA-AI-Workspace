"""RFC 6238 TOTP and recovery-code helpers using only the standard library.

Hashing of recovery codes (Argon2id) is done by the auth layer; this module only
generates and normalizes them.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote, urlencode

DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
_ALGOS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}

# 32 symbols, no I, O, 0, 1 (ambiguous). 10 symbols = 50 bits of entropy per code.
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RECOVERY_CODE_LEN = 10


def generate_secret(nbytes: int = 20) -> str:
    """Random shared secret, base32 without padding (160 bits by default)."""
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _decode_secret(secret_b32: str) -> bytes:
    cleaned = secret_b32.replace(" ", "").replace("-", "").upper()
    return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))


def hotp(key: bytes, counter: int, digits: int = DEFAULT_DIGITS, algo: str = "SHA1") -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), _ALGOS[algo]).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def time_step(now: float, period: int = DEFAULT_PERIOD) -> int:
    return int(now // period)


def totp_at(key: bytes, now: float, *, digits: int = DEFAULT_DIGITS, period: int = DEFAULT_PERIOD, algo: str = "SHA1") -> str:
    return hotp(key, time_step(now, period), digits, algo)


def verify(secret_b32: str, code: str, now: float, *, window: int = 1, last_step: int | None = None,
           digits: int = DEFAULT_DIGITS, period: int = DEFAULT_PERIOD) -> int | None:
    """Return the matched time step, or None.

    Accepts the current step +/- ``window``. A step <= ``last_step`` is rejected (replay).
    All candidates are compared in constant time and every candidate is always checked.
    """
    code = (code or "").strip().replace(" ", "")
    if len(code) != digits or not code.isdigit():
        return None
    try:
        key = _decode_secret(secret_b32)
    except ValueError:
        return None
    current = time_step(now, period)
    matched: int | None = None
    for step in range(current - window, current + window + 1):
        if step < 0:
            continue
        if hmac.compare_digest(hotp(key, step, digits), code) and (last_step is None or step > last_step):
            if matched is None or step > matched:
                matched = step
    return matched


def provisioning_uri(secret_b32: str, account: str, issuer: str = "OMNIA") -> str:
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
                       "digits": DEFAULT_DIGITS, "period": DEFAULT_PERIOD}, quote_via=quote)
    return f"otpauth://totp/{label}?{query}"


def generate_recovery_codes(count: int = 10) -> list[str]:
    codes: set[str] = set()
    while len(codes) < count:
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_LEN))
        codes.add(f"{raw[:5]}-{raw[5:]}")
    return sorted(codes, key=lambda _c: secrets.randbits(32))


def normalize_recovery_code(text: str) -> str | None:
    """Uppercase, strip separators/spaces; return canonical 'XXXXX-XXXXX' or None if invalid."""
    raw = "".join(ch for ch in (text or "").upper() if ch not in " -")
    if len(raw) != RECOVERY_CODE_LEN or any(ch not in RECOVERY_ALPHABET for ch in raw):
        return None
    return f"{raw[:5]}-{raw[5:]}"
