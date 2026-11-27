import pytest
import encryption as enc


def test_roundtrip():
    k = enc.generate_master_key()
    n, c, t = enc.encrypt_vault(k, b"secret doc")
    assert enc.decrypt_vault(k, n, c, t) == b"secret doc"


def test_wrong_key_rejected():
    n, c, t = enc.encrypt_vault(enc.generate_master_key(), b"x")
    with pytest.raises(enc.DecryptionError):
        enc.decrypt_vault(enc.generate_master_key(), n, c, t)


def test_modified_ciphertext_rejected():
    k = enc.generate_master_key()
    n, c, t = enc.encrypt_vault(k, b"hello world")
    with pytest.raises(enc.DecryptionError):
        enc.decrypt_vault(k, n, bytes([c[0] ^ 1]) + c[1:], t)
