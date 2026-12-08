"""Console sign-in: scrypt password hashes, TOTP multi-factor (RFC 6238), sessions and lockout."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

SCRYPT = dict(n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
MIN_PASSWORD = 12


def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${salt.hex()}${dk.hex()}"


def check_password(pw, stored):
    try:
        _, n, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), **dict(SCRYPT, n=int(n)))
        return hmac.compare_digest(got.hex(), dk)
    except (ValueError, AttributeError):
        return False


def password_problem(pw, user=""):
    """Return why a password is not acceptable, or None. ASD: long passphrases beat complexity rules."""
    if len(pw) < MIN_PASSWORD:
        return f"use at least {MIN_PASSWORD} characters (a passphrase of 3-4 words is easiest)"
    if user and len(user) >= 4 and user.lower() in pw.lower():
        return "do not include the user name"
    if len(set(pw)) < 5:
        return "too repetitive"
    return None


# ---------------------------------------------------------------- TOTP
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret, t=None, step=30, digits=6):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((time.time() if t is None else t) // step)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


def check_totp(secret, code, last_counter=0, t=None, step=30):
    """Accept the current code or one step either side (clock drift). Returns the matched counter,
    or 0 when wrong. A counter <= last_counter is refused so a code cannot be replayed."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return 0
    now = time.time() if t is None else t
    for d in (0, -1, 1):
        c = int(now // step) + d
        if c > last_counter and hmac.compare_digest(totp(secret, c * step), code):
            return c
    return 0


def otpauth_uri(secret, user, issuer="AttackGuard Console"):
    return (f"otpauth://totp/{quote(issuer)}:{quote(user)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period=30")


def token_hash(tok):
    return hashlib.sha256(tok.encode()).hexdigest()
