import os
import hashlib
import hmac
import time
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


class AESCipher:
    """
    Handles all symmetric encryption operations for the key system.
    Uses AES-256-CBC with PKCS7 padding. Every encrypt call generates
    a fresh IV so identical plaintexts never produce identical ciphertext.
    """

    def __init__(self, key_hex: str):
        self._key = bytes.fromhex(key_hex)
        if len(self._key) != 32:
            raise ValueError("key must be 32 bytes for AES-256")

    def encrypt(self, plaintext: str) -> bytes:
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext.encode()) + padder.finalize()
        cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv), backend=default_backend())
        enc = cipher.encryptor()
        ct = enc.update(padded) + enc.finalize()
        # iv is prepended so the decrypt side can split it off
        return iv + ct

    def decrypt(self, data: bytes) -> str:
        iv, ct = data[:16], data[16:]
        cipher = Cipher(algorithms.AES(self._key), modes.CBC(iv), backend=default_backend())
        dec = cipher.decryptor()
        padded = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode()


def generate_token(hwid: str, key: str, ttl: int) -> str:
    """
    Build a session token tied to the users hardware and license key.
    The token embeds an expiry timestamp so we dont need to track sessions
    server-side beyond the initial validation.
    """
    expiry = int(time.time()) + ttl
    payload = f"{hwid}:{key}:{expiry}"
    sig = hmac.new(
        key.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: str) -> dict | None:
    """
    Returns the parsed token fields if the signature checks out and
    the token hasnt expired. None otherwise.
    """
    parts = token.rsplit(":", 1)
    if len(parts) != 2:
        return None
    payload, sig = parts
    segments = payload.split(":")
    if len(segments) != 3:
        return None
    hwid, key, expiry_str = segments
    expected = hmac.new(
        key.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    if int(expiry_str) < int(time.time()):
        return None
    return {"hwid": hwid, "key": key, "expiry": int(expiry_str)}


def hash_hwid(hwid: str) -> str:
    """
    One-way hash so we never store raw hardware identifiers in the db.
    Uses SHA-256 with a static salt derived from the hwid itself to
    keep things deterministic for lookups.
    """
    salt = hashlib.sha256(hwid[:8].encode()).hexdigest()[:16]
    return hashlib.sha256(f"{salt}{hwid}".encode()).hexdigest()


def generate_key(prefix: str = "SL", length: int = 24) -> str:
    """
    Produce a license key like SL-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
    Uses secrets module for cryptographic randomness.
    """
    charset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I to avoid confusion
    raw = "".join(secrets.choice(charset) for _ in range(length))
    chunks = [raw[i:i+4] for i in range(0, len(raw), 4)]
    return f"{prefix}-" + "-".join(chunks)
