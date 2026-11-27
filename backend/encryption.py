"""Vault encryption with AES-256-GCM (authenticated encryption) via PyCryptodome."""
import secrets
from Crypto.Cipher import AES


class DecryptionError(Exception):
    pass


def generate_master_key() -> bytes:
    """256-bit key from the OS cryptographically secure RNG."""
    return secrets.token_bytes(32)


def encrypt_vault(key: bytes, plaintext: bytes):
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce, ciphertext, tag


def decrypt_vault(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Raises DecryptionError if the key is wrong or ciphertext was modified."""
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except (ValueError, KeyError):
        raise DecryptionError("Authentication failed: wrong key or modified data")
