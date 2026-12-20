"""Secret encryption for OMNIA.

Design (see review doc B8):
- A 32-byte master key lives OUTSIDE the database (key file; DPAPI-wrapped on Windows).
- Purpose subkeys are derived with HKDF-SHA256 so one purpose cannot decrypt another.
- Secrets are stored as AES-256-GCM envelopes: ``v1:<key_id>:<nonce>:<ciphertext>``.
- Associated data binds each ciphertext to (purpose, context..., key_id), so a ciphertext
  copied to another row or purpose fails to decrypt.
- ``export_master_key`` / ``import_master_key`` give a passphrase-protected offline copy.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_VERSION = "v1"
MASTER_KEY_BYTES = 32
NONCE_BYTES = 12

_PLAIN_HEADER = "OMNIA-KEY-v1"
_DPAPI_HEADER = "OMNIA-DPAPI-v1"
_EXPORT_FORMAT = "omnia-key-export-v1"

# scrypt cost used for real exports; callers/tests may lower it. Upper bounds protect imports.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
_SCRYPT_MAX_N = 2**20
MIN_PASSPHRASE_CHARS = 12


class CryptoError(Exception):
    """Base class. Messages never contain key material or plaintext."""


class DecryptionError(CryptoError):
    pass


class KeyUnavailableError(CryptoError):
    """The envelope was made with a key this process does not hold."""


class KeyFileError(CryptoError):
    pass


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # binascii.Error, ValueError
        raise DecryptionError("malformed base64") from exc


def generate_master_key() -> bytes:
    return secrets.token_bytes(MASTER_KEY_BYTES)


def _check_master(master: bytes) -> None:
    if not isinstance(master, (bytes, bytearray)) or len(master) != MASTER_KEY_BYTES:
        raise CryptoError("master key must be exactly 32 bytes")


def key_id_for(master: bytes) -> str:
    """Short public label for a master key (HKDF-derived, reveals nothing useful)."""
    _check_master(master)
    return HKDF(hashes.SHA256(), 6, None, b"omnia/key-id/v1").derive(bytes(master)).hex()


def derive_subkey(master: bytes, purpose: str) -> bytes:
    _check_master(master)
    if not purpose:
        raise CryptoError("purpose is required")
    return HKDF(hashes.SHA256(), 32, None, b"omnia/subkey/v1/" + purpose.encode("utf-8")).derive(bytes(master))


def _aad(purpose: str, context: Sequence[str], key_id: str) -> bytes:
    # JSON list => unambiguous encoding (no delimiter-injection between fields).
    return json.dumps([purpose, *context, key_id], ensure_ascii=True, separators=(",", ":")).encode("ascii")


class SecretBox:
    """Encrypts/decrypts small secrets (API keys, TOTP secrets)."""

    def __init__(self, keys: Mapping[str, bytes], current_key_id: str):
        if current_key_id not in keys:
            raise KeyUnavailableError("current key id is not in the key ring")
        for kid, key in keys.items():
            _check_master(key)
            if key_id_for(key) != kid:
                raise CryptoError("key id does not match key")
        self._keys = {k: bytes(v) for k, v in keys.items()}
        self._current = current_key_id

    @classmethod
    def from_master(cls, master: bytes) -> "SecretBox":
        kid = key_id_for(master)
        return cls({kid: master}, kid)

    @property
    def current_key_id(self) -> str:
        return self._current

    def encrypt(self, plaintext: str | bytes, *, purpose: str, context: Sequence[str] = ()) -> str:
        data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        key = derive_subkey(self._keys[self._current], purpose)
        nonce = os.urandom(NONCE_BYTES)
        ct = AESGCM(key).encrypt(nonce, data, _aad(purpose, context, self._current))
        return f"{ENVELOPE_VERSION}:{self._current}:{_b64e(nonce)}:{_b64e(ct)}"

    @staticmethod
    def _parse(token: str) -> tuple[str, bytes, bytes]:
        parts = token.split(":") if isinstance(token, str) else []
        if len(parts) != 4 or parts[0] != ENVELOPE_VERSION:
            raise DecryptionError("unsupported or malformed envelope")
        nonce, ct = _b64d(parts[2]), _b64d(parts[3])
        if len(nonce) != NONCE_BYTES or len(ct) < 16:
            raise DecryptionError("malformed envelope")
        return parts[1], nonce, ct

    def decrypt(self, token: str, *, purpose: str, context: Sequence[str] = ()) -> bytes:
        kid, nonce, ct = self._parse(token)
        if kid not in self._keys:
            raise KeyUnavailableError("envelope was encrypted with an unknown key")
        key = derive_subkey(self._keys[kid], purpose)
        try:
            return AESGCM(key).decrypt(nonce, ct, _aad(purpose, context, kid))
        except InvalidTag as exc:
            raise DecryptionError("decryption failed") from exc

    def decrypt_text(self, token: str, *, purpose: str, context: Sequence[str] = ()) -> str:
        try:
            return self.decrypt(token, purpose=purpose, context=context).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError("decrypted data is not valid text") from exc

    def needs_rotation(self, token: str) -> bool:
        kid, _, _ = self._parse(token)
        return kid != self._current

    def reencrypt(self, token: str, *, purpose: str, context: Sequence[str] = ()) -> str:
        return self.encrypt(self.decrypt(token, purpose=purpose, context=context), purpose=purpose, context=context)


# ---------------------------------------------------------------- DPAPI (Windows only)

def _dpapi(data: bytes, protect: bool) -> bytes:  # pragma: no cover - Windows only, untested on Linux
    if sys.platform != "win32":
        raise KeyFileError("DPAPI is only available on Windows")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(in_blob), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob))
    if not ok:
        raise KeyFileError("Windows DPAPI call failed (different Windows user or machine?)")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


# ---------------------------------------------------------------- key file store

class MasterKeyStore:
    """Master key file. Never inside the database, never in .env."""

    def __init__(self, path: Path | str, *, protector: str = "auto"):
        if protector not in {"auto", "dpapi", "file"}:
            raise ValueError("protector must be auto, dpapi or file")
        self.path = Path(path)
        self.protector = ("dpapi" if sys.platform == "win32" else "file") if protector == "auto" else protector

    def exists(self) -> bool:
        return self.path.is_file()

    def create(self) -> bytes:
        """Create a new key file. Refuses to overwrite an existing one."""
        master = generate_master_key()
        self.write(master)
        return master

    def write(self, master: bytes) -> None:
        _check_master(master)
        if self.protector == "dpapi":
            body = _DPAPI_HEADER + "\n" + base64.b64encode(_dpapi(bytes(master), True)).decode("ascii") + "\n"
        else:
            body = _PLAIN_HEADER + "\n" + _b64e(bytes(master)) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise KeyFileError("key file already exists; refusing to overwrite") from exc
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
            fh.write(body)

    def load(self) -> bytes:
        if not self.exists():
            raise KeyFileError("key file not found")
        if os.name == "posix":
            mode = self.path.stat().st_mode & 0o777
            if mode & 0o007:
                raise KeyFileError("key file is world-accessible; fix permissions (chmod 600/640)")
        try:
            lines = self.path.read_text(encoding="ascii").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            raise KeyFileError("key file unreadable") from exc
        if len(lines) < 2:
            raise KeyFileError("key file is malformed")
        header, payload = lines[0].strip(), lines[1].strip()
        if header == _DPAPI_HEADER:
            try:
                master = _dpapi(base64.b64decode(payload, validate=True), False)
            except ValueError as exc:
                raise KeyFileError("key file is malformed") from exc
        elif header == _PLAIN_HEADER:
            try:
                master = _b64d(payload)
            except DecryptionError as exc:
                raise KeyFileError("key file is malformed") from exc
        else:
            raise KeyFileError("unknown key file format")
        if len(master) != MASTER_KEY_BYTES:
            raise KeyFileError("key file has wrong key length")
        return master


# ---------------------------------------------------------------- passphrase export / import

def _scrypt(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * 1024 * 1024)


def export_master_key(master: bytes, passphrase: str, *, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> str:
    """Return a JSON string safe to store offline. Needs the passphrase to import."""
    _check_master(master)
    if len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise CryptoError(f"passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    salt, nonce = os.urandom(16), os.urandom(NONCE_BYTES)
    header = {"format": _EXPORT_FORMAT, "kdf": "scrypt", "n": n, "r": r, "p": p, "salt": _b64e(salt), "nonce": _b64e(nonce)}
    aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii")
    ct = AESGCM(_scrypt(passphrase, salt, n, r, p)).encrypt(nonce, bytes(master), aad)
    return json.dumps({**header, "ciphertext": _b64e(ct)}, indent=2)


def import_master_key(blob: str, passphrase: str) -> bytes:
    try:
        doc = json.loads(blob)
        header = {k: doc[k] for k in ("format", "kdf", "n", "r", "p", "salt", "nonce")}
        ct = _b64d(doc["ciphertext"])
    except (ValueError, KeyError, TypeError) as exc:
        raise DecryptionError("malformed key export") from exc
    if header["format"] != _EXPORT_FORMAT or header["kdf"] != "scrypt":
        raise DecryptionError("unsupported key export format")
    n, r, p = header["n"], header["r"], header["p"]
    if not (isinstance(n, int) and isinstance(r, int) and isinstance(p, int)):
        raise DecryptionError("malformed key export")
    if n < 2 or n & (n - 1) or n > _SCRYPT_MAX_N or not (1 <= r <= 16) or not (1 <= p <= 4):
        raise DecryptionError("key export parameters out of range")
    aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii")
    try:
        master = AESGCM(_scrypt(passphrase, _b64d(header["salt"]), n, r, p)).decrypt(_b64d(header["nonce"]), ct, aad)
    except InvalidTag as exc:
        raise DecryptionError("wrong passphrase or damaged export") from exc
    _check_master(master)
    return master
