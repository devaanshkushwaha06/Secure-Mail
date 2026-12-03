"""
Unit tests for AES-256-GCM Authenticated Symmetric Encryption.
Tests:
1. AES-256 key generation (32 bytes / 256 bits).
2. 96-bit nonce generation (12 bytes).
3. Nonce freshness across multiple encryptions.
4. Successful AES-256-GCM encryption and decryption.
5. Strict failure (InvalidTag) when ciphertext is tampered.
6. Strict failure (InvalidTag) when authentication tag is tampered.
7. Strict failure (InvalidTag) when wrong key is supplied.
8. Rejection of invalid key/nonce/tag parameters.
"""

import os
import pytest
from cryptography.exceptions import InvalidTag
from crypto.aes_gcm import AESGCMManager


def test_aes_key_and_nonce_generation():
    """Verify key and nonce generation sizes."""
    key = AESGCMManager.generate_session_key()
    assert len(key) == 32  # 256 bits

    nonce = AESGCMManager.generate_nonce()
    assert len(nonce) == 12  # 96 bits


def test_nonce_freshness():
    """Verify nonces are cryptographically unique and never duplicated."""
    nonces = {AESGCMManager.generate_nonce() for _ in range(100)}
    assert len(nonces) == 100


def test_aes_gcm_roundtrip():
    """Verify successful encryption and decryption with valid key and tag."""
    key = AESGCMManager.generate_session_key()
    plaintext = b"Confidential Email Payload Content for SecureMail prototype."
    
    nonce, ciphertext, tag = AESGCMManager.encrypt(key, plaintext)
    
    assert len(nonce) == 12
    assert len(tag) == 16
    assert ciphertext != plaintext
    
    decrypted = AESGCMManager.decrypt(key, nonce, ciphertext, tag)
    assert decrypted == plaintext


def test_aes_gcm_ciphertext_tampering():
    """Verify InvalidTag is raised when ciphertext is modified."""
    key = AESGCMManager.generate_session_key()
    plaintext = b"Sensitive communication between Alice and Bob."
    nonce, ciphertext, tag = AESGCMManager.encrypt(key, plaintext)

    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01  # Flip one bit

    with pytest.raises(InvalidTag):
        AESGCMManager.decrypt(key, nonce, bytes(tampered_ciphertext), tag)


def test_aes_gcm_tag_tampering():
    """Verify InvalidTag is raised when authentication tag is modified."""
    key = AESGCMManager.generate_session_key()
    plaintext = b"Sensitive communication between Alice and Bob."
    nonce, ciphertext, tag = AESGCMManager.encrypt(key, plaintext)

    tampered_tag = bytearray(tag)
    tampered_tag[-1] ^= 0x01  # Flip one bit

    with pytest.raises(InvalidTag):
        AESGCMManager.decrypt(key, nonce, ciphertext, bytes(tampered_tag))


def test_aes_gcm_wrong_key():
    """Verify InvalidTag is raised when decrypted with an incorrect AES key."""
    key1 = AESGCMManager.generate_session_key()
    key2 = AESGCMManager.generate_session_key()
    plaintext = b"Sensitive message content."

    nonce, ciphertext, tag = AESGCMManager.encrypt(key1, plaintext)

    with pytest.raises(InvalidTag):
        AESGCMManager.decrypt(key2, nonce, ciphertext, tag)


def test_aes_gcm_invalid_arguments():
    """Verify parameter validations."""
    key = AESGCMManager.generate_session_key()
    nonce = AESGCMManager.generate_nonce()
    tag = os.urandom(16)
    
    # Invalid key length
    with pytest.raises(ValueError, match="AES key must be 32 bytes"):
        AESGCMManager.decrypt(os.urandom(16), nonce, b"dummy", tag)

    # Invalid nonce length
    with pytest.raises(ValueError, match="Nonce must be 12 bytes"):
        AESGCMManager.decrypt(key, os.urandom(16), b"dummy", tag)

    # Invalid tag length
    with pytest.raises(ValueError, match="Authentication tag must be 16 bytes"):
        AESGCMManager.decrypt(key, nonce, b"dummy", os.urandom(12))
