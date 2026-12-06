"""Static-analysis comparison using safer contemporary cryptographic practices.

The examples are illustrative and are deliberately not called.
"""

import hashlib
import hmac
import os
import secrets

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def secure_examples() -> None:
    """Illustrate secret loading, password hashing, tokens, AEAD, and verified TLS."""
    secret = os.environ.get("CRYPTOGUARD_DEMO_API_KEY")
    password_hash = hashlib.scrypt(
        b"synthetic demo password",
        salt=secrets.token_bytes(16),
        n=2**14,
        r=8,
        p=1,
    )
    generated_value = secrets.token_urlsafe(32)
    mac = hmac.new(secrets.token_bytes(32), b"demo payload", hashlib.sha256).hexdigest()

    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    AESGCM(key).encrypt(nonce, b"synthetic demo payload", None)
    requests.get("https://example.invalid/", verify=True, timeout=5)
    print(secret, password_hash, generated_value, mac)


ML_KEM_REFERENCE = "ML-KEM (NIST FIPS 203)"
ML_DSA_REFERENCE = "ML-DSA (NIST FIPS 204)"
SLH_DSA_REFERENCE = "SLH-DSA (NIST FIPS 205)"
