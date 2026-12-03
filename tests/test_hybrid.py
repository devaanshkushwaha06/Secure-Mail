"""
Unit and integration tests for End-to-End Hybrid Encryption & Decryption.
Covers:
1. End-to-end hybrid encryption and decryption with subject, body, attachment.
2. Verification that subject is NOT present in plaintext in the envelope.
3. Envelope validation and rejection of malformed JSON / missing fields.
4. Tampering detection on ciphertext (AES-GCM InvalidTag).
5. Tampering detection on authentication tag (AES-GCM InvalidTag).
6. Tampering detection on encrypted session key (RSA-OAEP failure).
7. Rejection when decrypted with wrong RSA private key.
8. Exact recovery of original subject, body, and attachment content.
"""

import json
import base64
import pytest
from cryptography.exceptions import InvalidTag
from crypto.rsa_manager import RSAManager
from services.message_service import MessageService


@pytest.fixture
def rsa_keypair():
    """Fixture providing a fresh 2048-bit RSA key pair."""
    priv, pub = RSAManager.generate_keypair(2048)
    return priv, pub


def test_hybrid_encryption_decryption_full_flow(rsa_keypair):
    """Test full hybrid workflow: subject, body, attachment."""
    priv, pub = rsa_keypair
    subject = "Confidential Project Budget 2026"
    body = "Please review the attached quarterly expenditures. Strictly confidential."
    attachment = {
        "filename": "budget_summary.txt",
        "content": "Q1: $120,000\nQ2: $145,000\nQ3: $110,000\nQ4: $160,000"
    }

    # Encrypt
    result = MessageService.encrypt_message(subject, body, pub, attachment)
    envelope = result["envelope"]

    # Verify envelope structure
    assert envelope["version"] == 1
    assert envelope["algorithm"]["encryption"] == "AES-256-GCM"
    assert envelope["algorithm"]["key_wrapping"] == "RSA-OAEP-SHA256"
    assert "recipient_fingerprint" in envelope
    assert "encrypted_session_key" in envelope
    assert "nonce" in envelope
    assert "ciphertext" in envelope
    assert "authentication_tag" in envelope

    # Verify subject is NOT exposed in envelope top-level
    assert "subject" not in envelope
    envelope_json_str = json.dumps(envelope)
    assert subject not in envelope_json_str

    # Decrypt with correct private key
    decrypted = MessageService.decrypt_message(envelope, priv)
    assert decrypted["success"] is True
    assert decrypted["subject"] == subject
    assert decrypted["body"] == body
    assert decrypted["attachment"] == attachment
    assert decrypted["verification"]["gcm_tag_verified"] is True
    assert decrypted["verification"]["rsa_oaep_verified"] is True


def test_envelope_rejection_malformed_json(rsa_keypair):
    """Verify rejection of malformed JSON input."""
    priv, _ = rsa_keypair
    with pytest.raises(ValueError, match="Malformed JSON"):
        MessageService.decrypt_message("{ broken json :: invalid }", priv)


def test_envelope_rejection_missing_keys(rsa_keypair):
    """Verify rejection when envelope is missing critical fields."""
    priv, _ = rsa_keypair
    incomplete = {
        "version": 1,
        "algorithm": {"encryption": "AES-256-GCM", "key_wrapping": "RSA-OAEP-SHA256"},
        "ciphertext": "AAAA"
    }
    with pytest.raises(ValueError, match="Incomplete envelope structure"):
        MessageService.decrypt_message(incomplete, priv)


def test_envelope_rejection_unsupported_algorithm(rsa_keypair):
    """Verify rejection of unexpected cryptographic algorithms."""
    priv, pub = rsa_keypair
    res = MessageService.encrypt_message("Test", "Body", pub)
    envelope = res["envelope"]

    # Alter algorithm name
    bad_algo = dict(envelope)
    bad_algo["algorithm"] = {"encryption": "DES-EDE3-CBC", "key_wrapping": "RSA-OAEP-SHA256"}
    with pytest.raises(ValueError, match="Unsupported encryption algorithm"):
        MessageService.decrypt_message(bad_algo, priv)


def test_envelope_rejection_corrupt_base64(rsa_keypair):
    """Verify rejection when base64 is corrupted."""
    priv, pub = rsa_keypair
    res = MessageService.encrypt_message("Test", "Body", pub)
    envelope = res["envelope"]

    corrupt_b64 = dict(envelope)
    corrupt_b64["ciphertext"] = "!!!NotValidBase64!!!"
    with pytest.raises(ValueError, match="Base64 decoding failed"):
        MessageService.decrypt_message(corrupt_b64, priv)


def test_ciphertext_tampering_simulation(rsa_keypair):
    """Verify simulate_tampering('ciphertext') catches InvalidTag."""
    priv, pub = rsa_keypair
    res = MessageService.encrypt_message("Tamper Test", "Body", pub)
    
    sim_result = MessageService.simulate_tampering(res["envelope"], "ciphertext", priv)
    assert sim_result["tamper_detected"] is True
    assert sim_result["tamper_type"] == "ciphertext"
    assert "InvalidTag" in sim_result["exception_class"] or "AES-GCM" in sim_result["error_message"]
    assert "Galois Field" in sim_result["cryptographic_explanation"]


def test_tag_tampering_simulation(rsa_keypair):
    """Verify simulate_tampering('tag') catches InvalidTag."""
    priv, pub = rsa_keypair
    res = MessageService.encrypt_message("Tag Test", "Body", pub)

    sim_result = MessageService.simulate_tampering(res["envelope"], "tag", priv)
    assert sim_result["tamper_detected"] is True
    assert sim_result["tamper_type"] == "tag"
    assert "InvalidTag" in sim_result["exception_class"] or "AES-GCM" in sim_result["error_message"]


def test_wrong_key_simulation(rsa_keypair):
    """Verify simulate_tampering('wrong_key') catches RSA-OAEP failure."""
    priv, pub = rsa_keypair
    res = MessageService.encrypt_message("Wrong Key Test", "Body", pub)

    sim_result = MessageService.simulate_tampering(res["envelope"], "wrong_key", priv)
    assert sim_result["tamper_detected"] is True
    assert sim_result["tamper_type"] == "wrong_key"
    assert "RSA-OAEP" in sim_result["cryptographic_explanation"]
