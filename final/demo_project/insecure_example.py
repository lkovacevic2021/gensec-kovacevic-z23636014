"""Static-analysis demo containing synthetic, intentionally insecure examples.

The functions are deliberately not called. Do not use the placeholder credentials.
"""

import hashlib
import random

import requests
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def insecure_credential_examples() -> None:
    """Provide obviously fake values for the local credential scanner."""
    api_key = "CGUARD_DEMO_FAKE_API_KEY_NOT_VALID"
    password = "synthetic-demo-password-not-valid"
    access_token = "CGUARD_DEMO_FAKE_ACCESS_TOKEN_NOT_VALID"
    private_key = "SYNTHETIC_DEMO_PRIVATE_KEY_NOT_VALID"
    print(api_key, password, access_token, private_key)


def insecure_crypto_examples() -> None:
    """Show weak primitives for static detection; this function is never invoked."""
    digest = hashlib.md5(b"synthetic demo payload").hexdigest()
    api_token = random.getrandbits(128)
    requests.get("https://example.invalid/", verify=False, timeout=5)

    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec.generate_private_key(ec.SECP256R1())
    print(digest, api_token)
