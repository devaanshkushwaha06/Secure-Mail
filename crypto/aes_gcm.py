"""
AES-256-GCM Symmetric Encryption and Authentication Module.

Complies with the SecureMail specification:
- AES-256 (32-byte key) generated freshly per message.
- 96-bit (12-byte) nonce generated securely per encryption (never reused).
- Galois/Counter Mode (GCM) provides confidentiality and integrity.
- Authentication tag (16 bytes / 128-bit) preserved and validated.
- Strict authentication: Never releases plaintext if tag verification fails.
"""

import os
from typing import Tuple, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


class AESGCMManager:
    """Manages AES-256-GCM key generation, encryption, and decryption."""

    TAG_LENGTH = 16  # 128 bits
    NONCE_LENGTH = 12  # 96 bits
    KEY_LENGTH = 32  # 256 bits

    @classmethod
    def generate_session_key(cls) -> bytes:
        """Generate a fresh cryptographically secure 256-bit (32 bytes) AES key."""
        return os.urandom(cls.KEY_LENGTH)

    @classmethod
    def generate_nonce(cls) -> bytes:
        """Generate a fresh cryptographically secure 96-bit (12 bytes) GCM nonce."""
        return os.urandom(cls.NONCE_LENGTH)

    @classmethod
    def encrypt(
        cls,
        key: bytes,
        plaintext: bytes,
        associated_data: Optional[bytes] = None
    ) -> Tuple[bytes, bytes, bytes]:
        """
        Encrypt plaintext using AES-256-GCM.
        Generates a fresh 96-bit nonce.
        
        Returns:
            Tuple of (nonce, ciphertext, authentication_tag)
        """
        if len(key) != cls.KEY_LENGTH:
            raise ValueError(f"AES key must be {cls.KEY_LENGTH} bytes (256 bits), got {len(key)} bytes.")

        nonce = cls.generate_nonce()
        aesgcm = AESGCM(key)
        
        # AESGCM.encrypt appends the 16-byte tag to the ciphertext
        encrypted = aesgcm.encrypt(nonce, plaintext, associated_data)
        
        ciphertext = encrypted[:-cls.TAG_LENGTH]
        tag = encrypted[-cls.TAG_LENGTH:]
        
        return nonce, ciphertext, tag

    @classmethod
    def decrypt(
        cls,
        key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        tag: bytes,
        associated_data: Optional[bytes] = None
    ) -> bytes:
        """
        Decrypt and authenticate ciphertext using AES-256-GCM.
        
        CRITICAL SECURITY REQUIREMENT:
        Plaintext is only returned if the authentication tag verifies successfully.
        If tag mismatch or corrupted ciphertext, raises InvalidTag.
        """
        if len(key) != cls.KEY_LENGTH:
            raise ValueError(f"AES key must be {cls.KEY_LENGTH} bytes (256 bits), got {len(key)} bytes.")
        
        if len(nonce) != cls.NONCE_LENGTH:
            raise ValueError(f"Nonce must be {cls.NONCE_LENGTH} bytes (96 bits), got {len(nonce)} bytes.")

        if len(tag) != cls.TAG_LENGTH:
            raise ValueError(f"Authentication tag must be {cls.TAG_LENGTH} bytes (128 bits), got {len(tag)} bytes.")

        aesgcm = AESGCM(key)
        # Recombine ciphertext + tag for AESGCM decrypt
        combined = ciphertext + tag
        
        try:
            plaintext = aesgcm.decrypt(nonce, combined, associated_data)
            return plaintext
        except InvalidTag:
            # Re-raise explicit InvalidTag
            raise InvalidTag("AES-GCM authentication failed: Ciphertext or authentication tag was modified or corrupted.")
        except Exception as e:
            raise InvalidTag(f"Decryption failed due to cryptographic error: {str(e)}")
