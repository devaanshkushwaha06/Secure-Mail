"""
RSA Key Management and RSA-OAEP Key Wrapping Module.

Complies with the SecureMail specification:
- Generates 2048-bit and 3072-bit RSA key pairs with public exponent 65537.
- RSA-OAEP wrapping/unwrapping with SHA-256 and MGF1(SHA-256).
- Secure password-protected PKCS#8 export for private keys.
- PEM export for public keys.
- Public key fingerprinting (SHA-256).
- Zero plaintext leakage of private keys.
"""

import base64
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


class RSAManager:
    """Manages RSA key generation, serialization, and RSA-OAEP wrapping."""

    @staticmethod
    def generate_keypair(key_size: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Generate a cryptographically secure RSA key pair.
        Supported key sizes: 2048, 3072.
        """
        if key_size not in (2048, 3072):
            raise ValueError(f"Unsupported key size: {key_size}. Must be 2048 or 3072 bits.")
        
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size
        )
        return private_key, private_key.public_key()

    @staticmethod
    def export_public_key_pem(public_key: rsa.RSAPublicKey) -> str:
        """Export RSA public key to PEM format (SubjectPublicKeyInfo)."""
        pem_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem_bytes.decode("utf-8")

    @staticmethod
    def export_private_key_pem_encrypted(private_key: rsa.RSAPrivateKey, password: str) -> str:
        """
        Export RSA private key only as an explicitly password-protected PEM (PKCS#8).
        Raises ValueError if password is empty.
        """
        if not password or len(password.strip()) == 0:
            raise ValueError("A password is strictly required to export the RSA private key.")
        
        pem_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8"))
        )
        return pem_bytes.decode("utf-8")

    @staticmethod
    def load_public_key_from_pem(pem_data: str) -> rsa.RSAPublicKey:
        """Load an RSA public key from a PEM string."""
        try:
            public_key = serialization.load_pem_public_key(pem_data.encode("utf-8"))
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise ValueError("The provided PEM does not contain a valid RSA public key.")
            return public_key
        except Exception as e:
            raise ValueError(f"Failed to parse RSA public key PEM: {str(e)}")

    @staticmethod
    def load_private_key_from_pem(pem_data: str, password: Optional[str] = None) -> rsa.RSAPrivateKey:
        """
        Load an RSA private key from a PEM string, decrypting with password if encrypted.
        """
        try:
            pwd_bytes = password.encode("utf-8") if password else None
            private_key = serialization.load_pem_private_key(
                pem_data.encode("utf-8"),
                password=pwd_bytes
            )
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise ValueError("The provided PEM does not contain a valid RSA private key.")
            return private_key
        except Exception as e:
            raise ValueError(f"Failed to parse or decrypt RSA private key: {str(e)}")

    @staticmethod
    def get_public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
        """
        Calculate SHA-256 fingerprint of the SubjectPublicKeyInfo DER encoding.
        Format: SHA256:xx:xx:...
        """
        der_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        digest = hashes.Hash(hashes.SHA256())
        digest.update(der_bytes)
        fp_hex = digest.finalize().hex()
        # Format in pairs of hex chars
        formatted = ":".join(fp_hex[i:i+2] for i in range(0, len(fp_hex), 2))
        return f"SHA256:{formatted}"

    @staticmethod
    def encrypt_session_key(public_key: rsa.RSAPublicKey, session_key: bytes) -> bytes:
        """
        Wrap/encrypt a 256-bit AES session key using RSA-OAEP with SHA-256 and MGF1(SHA-256).
        """
        if len(session_key) != 32:
            raise ValueError("Expected 256-bit (32 bytes) AES session key.")

        encrypted_key = public_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return encrypted_key

    @staticmethod
    def decrypt_session_key(private_key: rsa.RSAPrivateKey, encrypted_session_key: bytes) -> bytes:
        """
        Unwrap/decrypt an encrypted AES session key using RSA-OAEP with SHA-256 and MGF1(SHA-256).
        Validates that the recovered key is exactly 256 bits (32 bytes).
        Raises ValueError or cryptography exception if decryption fails.
        """
        try:
            session_key = private_key.decrypt(
                encrypted_session_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except Exception as e:
            raise ValueError(f"RSA-OAEP decryption failed: {str(e)}")

        if len(session_key) != 32:
            raise ValueError(f"Recovered session key length is invalid: {len(session_key)} bytes (expected 32 bytes).")

        return session_key

    @staticmethod
    def sign_data(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
        """
        Generate a digital signature over arbitrary data using RSA-PSS with SHA-256 and MGF1(SHA-256).
        Provides non-repudiation and anti-spoofing verification.
        """
        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return signature

    @staticmethod
    def verify_signature(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> bool:
        """
        Verify an RSA-PSS digital signature over data using SHA-256 and MGF1(SHA-256).
        Returns True if signature is cryptographically valid, False if invalid/tampered.
        """
        try:
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False
        except Exception:
            return False
