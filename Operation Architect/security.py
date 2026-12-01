"""PBKDF2 password verification and RFC 6238 TOTP, using Python stdlib."""
import base64
import hashlib
import hmac
import secrets
import struct
import time

ITERATIONS = 250_000

def password_record(password):
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS)
    return {'salt': salt.hex(), 'hash': derived.hex(), 'iterations': ITERATIONS}

def verify_password(password, record):
    try:
        expected = bytes.fromhex(record['hash'])
        salt = bytes.fromhex(record['salt'])
        iterations = int(record['iterations'])
        derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
        return hmac.compare_digest(derived, expected)
    except (ValueError, KeyError, TypeError):
        return False

def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii')

def totp_for_step(secret, step):
    key = base64.b32decode(secret, casefold=True)
    digest = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff
    return f'{number % 1_000_000:06d}'

def current_step(now=None):
    return int(time.time() if now is None else now) // 30

def matching_step(secret, otp, now=None, drift=1):
    if not isinstance(otp, str) or len(otp) != 6 or not otp.isascii() or not otp.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - drift, step + drift + 1):
        if candidate >= 0 and hmac.compare_digest(totp_for_step(secret, candidate), otp):
            return candidate
    return None
