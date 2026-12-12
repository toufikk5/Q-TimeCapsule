"""Q-TimeCapsule cryptography.

Three protections, as described in the project context:

1. Confidentiality: ML-KEM-768 (FIPS 203) establishes a fresh shared secret per
   file, HKDF-SHA-256 derives a 256-bit key, AES-256-GCM encrypts the document.
2. Integrity: a SHA-512 fingerprint of the original document.
3. Authenticity: an ML-DSA-65 (FIPS 204) signature over the capsule's evidence.
"""

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65 as DSA
from kyber_py.ml_kem import ML_KEM_768 as KEM

NONCE_LEN = 12  # 96-bit nonce, fresh for every file
HKDF_INFO = b"Q-TimeCapsule v1 document key"


class CryptoError(ValueError):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


# ---- Protection 2: integrity ----

def fingerprint(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


# ---- Protection 3: authenticity ----

def signing_keypair() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for ML-DSA-65."""
    return DSA.keygen()


def canonical(evidence: dict) -> bytes:
    """Deterministic bytes of the evidence, so signer and verifier sign the same thing."""
    return json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()


def sign(evidence: dict, secret_key: bytes) -> str:
    return b64(DSA.sign(secret_key, canonical(evidence)))


def verify_signature(evidence: dict, signature_b64: str, public_key: bytes) -> bool:
    try:
        return DSA.verify(public_key, canonical(evidence), unb64(signature_b64))
    except Exception:
        return False


# ---- Protection 1: confidentiality ----

def encryption_keypair() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for ML-KEM-768."""
    return KEM.keygen()


def _derive_key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(
        shared_secret
    )


def encrypt(data: bytes, public_key: bytes, aad: bytes) -> dict:
    shared_secret, kem_ct = KEM.encaps(public_key)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(_derive_key(shared_secret)).encrypt(nonce, data, aad)
    return {
        "kem": "ML-KEM-768",
        "kdf": "HKDF-SHA-256",
        "aead": "AES-256-GCM",
        "kem_ciphertext": b64(kem_ct),
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),  # includes the 128-bit GCM tag
    }


def decrypt(encrypted: dict, secret_key: bytes, aad: bytes) -> bytes:
    shared_secret = KEM.decaps(secret_key, unb64(encrypted["kem_ciphertext"]))
    try:
        return AESGCM(_derive_key(shared_secret)).decrypt(
            unb64(encrypted["nonce"]), unb64(encrypted["ciphertext"]), aad
        )
    except InvalidTag:
        raise CryptoError("Decryption failed: wrong key or tampered capsule.")
