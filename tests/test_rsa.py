"""
Unit tests for RSA Key Management and RSA-OAEP Key Wrapping.
Tests:
1. RSA key generation (2048 and 3072 bits).
2. RSA-OAEP wrapping/unwrapping of 256-bit AES session keys.
3. RSA private key password-protected export and reload.
4. Failure when wrong RSA private key is used.
5. Failure when encrypted session key is corrupted.
"""

import os
import pytest
from crypto.rsa_manager import RSAManager


def test_rsa_key_generation_2048():
    """Verify 2048-bit RSA key generation and attributes."""
    priv, pub = RSAManager.generate_keypair(2048)
    assert priv.key_size == 2048
    assert pub.key_size == 2048
    assert pub.public_numbers().e == 65537


def test_rsa_key_generation_3072():
    """Verify 3072-bit RSA key generation and attributes."""
    priv, pub = RSAManager.generate_keypair(3072)
    assert priv.key_size == 3072
    assert pub.key_size == 3072


def test_rsa_key_generation_invalid_size():
    """Verify rejection of non-approved key sizes (e.g. 1024 or 4096)."""
    with pytest.raises(ValueError, match="Unsupported key size"):
        RSAManager.generate_keypair(1024)


def test_rsa_public_key_export_import():
    """Verify PEM export and re-import of public key."""
    priv, pub = RSAManager.generate_keypair(2048)
    pem = RSAManager.export_public_key_pem(pub)
    assert "-----BEGIN PUBLIC KEY-----" in pem
    assert "-----END PUBLIC KEY-----" in pem
    
    reloaded_pub = RSAManager.load_public_key_from_pem(pem)
    assert reloaded_pub.key_size == pub.key_size
    assert reloaded_pub.public_numbers().n == pub.public_numbers().n


def test_rsa_private_key_encrypted_export_import():
    """Verify password-protected export of private key and reload."""
    priv, _ = RSAManager.generate_keypair(2048)
    password = "SuperSecretPassword123!"
    
    pem = RSAManager.export_private_key_pem_encrypted(priv, password)
    assert "-----BEGIN ENCRYPTED PRIVATE KEY-----" in pem or "-----BEGIN PRIVATE KEY-----" in pem
    
    # Successful reload with correct password
    reloaded_priv = RSAManager.load_private_key_from_pem(pem, password=password)
    assert reloaded_priv.key_size == 2048

    # Rejection with wrong password
    with pytest.raises(ValueError, match="Failed to parse or decrypt"):
        RSAManager.load_private_key_from_pem(pem, password="WrongPassword")

    # Rejection when exporting without password
    with pytest.raises(ValueError, match="password is strictly required"):
        RSAManager.export_private_key_pem_encrypted(priv, "")


def test_rsa_public_key_fingerprint():
    """Verify SHA-256 fingerprint generation."""
    _, pub = RSAManager.generate_keypair(2048)
    fp = RSAManager.get_public_key_fingerprint(pub)
    assert fp.startswith("SHA256:")
    assert len(fp) == len("SHA256:") + 32 * 2 + 31  # 32 hex pairs separated by colons


def test_rsa_oaep_encryption_decryption():
    """Verify wrapping and unwrapping of a 256-bit AES session key."""
    priv, pub = RSAManager.generate_keypair(2048)
    session_key = os.urandom(32)
    
    encrypted_key = RSAManager.encrypt_session_key(pub, session_key)
    assert len(encrypted_key) == 2048 // 8  # 256 bytes for 2048-bit modulus
    assert encrypted_key != session_key
    
    recovered_key = RSAManager.decrypt_session_key(priv, encrypted_key)
    assert recovered_key == session_key


def test_rsa_oaep_wrong_private_key_failure():
    """Verify failure when attempting to decrypt with wrong RSA private key."""
    _, pub1 = RSAManager.generate_keypair(2048)
    priv2, _ = RSAManager.generate_keypair(2048)
    session_key = os.urandom(32)

    encrypted_key = RSAManager.encrypt_session_key(pub1, session_key)

    with pytest.raises(ValueError, match="RSA-OAEP decryption failed"):
        RSAManager.decrypt_session_key(priv2, encrypted_key)


def test_rsa_oaep_corrupted_key_failure():
    """Verify failure when encrypted session key is corrupted."""
    priv, pub = RSAManager.generate_keypair(2048)
    session_key = os.urandom(32)

    encrypted_key = bytearray(RSAManager.encrypt_session_key(pub, session_key))
    encrypted_key[10] ^= 0xFF  # Corrupt a byte

    with pytest.raises(ValueError, match="RSA-OAEP decryption failed"):
        RSAManager.decrypt_session_key(priv, bytes(encrypted_key))


def test_rsa_pss_sign_and_verify():
    """Verify RSA-PSS digital signature generation and verification with SHA-256."""
    priv, pub = RSAManager.generate_keypair(2048)
    message = b"Cryptographic security test message for RSA-PSS"

    signature = RSAManager.sign_data(priv, message)
    assert len(signature) == 2048 // 8  # 256 bytes

    # Valid signature verifies True
    assert RSAManager.verify_signature(pub, signature, message) is True

    # Altered message fails verification
    altered_message = b"Cryptographic security test message for RSA-PSS - modified!"
    assert RSAManager.verify_signature(pub, signature, altered_message) is False

    # Corrupted signature fails verification
    corrupt_sig = bytearray(signature)
    corrupt_sig[5] ^= 0xFF
    assert RSAManager.verify_signature(pub, bytes(corrupt_sig), message) is False

    # Wrong public key fails verification
    _, wrong_pub = RSAManager.generate_keypair(2048)
    assert RSAManager.verify_signature(wrong_pub, signature, message) is False

