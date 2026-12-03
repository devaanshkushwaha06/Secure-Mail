"""
Unit and Integration Tests for RSA-PSS Digital Signatures, Replay Protection, and Mail Layer.
Covers signature generation, verification, replay caching, and mail spooling.
"""

import os
import json
import uuid
import pytest
from crypto.rsa_manager import RSAManager
from crypto.aes_gcm import AESGCMManager
from services.message_service import MessageService
from services.mail_service import MailService


@pytest.fixture(autouse=True)
def clean_test_cache():
    """Ensure replay cache is reset before each test."""
    MessageService.clear_replay_cache()
    yield
    MessageService.clear_replay_cache()


def test_hybrid_flow_with_rsa_pss_signature():
    """Test full encrypt and decrypt workflow with RSA-PSS digital signature."""
    sender_priv, sender_pub = RSAManager.generate_keypair(2048)
    receiver_priv, receiver_pub = RSAManager.generate_keypair(2048)

    subject = "Confidential Financial Report"
    body = "Quarterly profit increased by 28%. Non-repudiation verified."

    # Encrypt and digitally sign
    enc_res = MessageService.encrypt_message(
        subject=subject,
        body=body,
        public_key=receiver_pub,
        sender_private_key=sender_priv,
        sender_public_key=sender_pub
    )

    envelope = enc_res["envelope"]
    assert envelope["algorithm"]["signature"] == "RSA-PSS-SHA256"
    assert envelope["signature"] != ""
    assert envelope["sender_fingerprint"].startswith("SHA256:")

    # Decrypt and verify
    dec_res = MessageService.decrypt_message(
        envelope_data=envelope,
        private_key=receiver_priv,
        sender_public_key=sender_pub,
        check_replay=True
    )

    assert dec_res["success"] is True
    assert dec_res["status_label"] == "Decrypted and Verified"
    assert dec_res["status_color"] == "emerald"
    assert dec_res["signature_verified"] is True
    assert dec_res["replay_detected"] is False
    assert dec_res["subject"] == subject
    assert dec_res["body"] == body


def test_signature_tampering_triggers_unverified_status():
    """Tampering with the digital signature results in 'Tampered or Unverified'."""
    sender_priv, sender_pub = RSAManager.generate_keypair(2048)
    receiver_priv, receiver_pub = RSAManager.generate_keypair(2048)

    enc_res = MessageService.encrypt_message(
        subject="Important Notice",
        body="Sensitive content",
        public_key=receiver_pub,
        sender_private_key=sender_priv,
        sender_public_key=sender_pub
    )

    sim_res = MessageService.simulate_tampering(
        envelope_data=enc_res["envelope"],
        tamper_type="signature",
        private_key=receiver_priv
    )

    assert sim_res["tamper_detected"] is True
    assert sim_res["status_label"] == "Tampered or Unverified"
    assert sim_res["signature_verified"] is False
    assert "RSA-PSS" in sim_res["cryptographic_explanation"]


def test_replay_attack_rejection():
    """Resubmitting identical message ID triggers 'Replay rejected'."""
    sender_priv, sender_pub = RSAManager.generate_keypair(2048)
    receiver_priv, receiver_pub = RSAManager.generate_keypair(2048)

    enc_res = MessageService.encrypt_message(
        subject="Wire Transfer Order",
        body="Transfer $50,000 to Account #12345",
        public_key=receiver_pub,
        sender_private_key=sender_priv,
        sender_public_key=sender_pub
    )
    envelope = enc_res["envelope"]

    # First delivery: Accepted
    dec1 = MessageService.decrypt_message(envelope, receiver_priv, check_replay=True)
    assert dec1["status_label"] == "Decrypted and Verified"
    assert dec1["replay_detected"] is False

    # Second delivery (Attacker replays exact same envelope): REJECTED!
    dec2 = MessageService.decrypt_message(envelope, receiver_priv, check_replay=True)
    assert dec2["status_label"] == "Replay rejected"
    assert dec2["status_color"] == "amber"
    assert dec2["replay_detected"] is True
    assert "Replay detected" in dec2["replay_reason"]


def test_tamper_simulation_replay_type():
    """Test simulate_tampering with 'replay' type."""
    receiver_priv, receiver_pub = RSAManager.generate_keypair(2048)
    enc_res = MessageService.encrypt_message(
        subject="Check Replay Test",
        body="Testing replay simulation",
        public_key=receiver_pub
    )

    sim_res = MessageService.simulate_tampering(
        envelope_data=enc_res["envelope"],
        tamper_type="replay",
        private_key=receiver_priv
    )

    assert sim_res["tamper_detected"] is True
    assert sim_res["status_label"] == "Replay rejected"
    assert sim_res["replay_detected"] is True


def test_mail_service_mime_and_spool():
    """Test MIME building and SMTP spool delivery."""
    _, pub = RSAManager.generate_keypair(2048)
    enc_res = MessageService.encrypt_message("Meeting Notes", "Secret discussion", pub)

    # Build MIME message
    mime_msg = MailService.build_mime_email(
        sender="alice@test.com",
        recipient="bob@test.com",
        subject="Project Update",
        envelope=enc_res["envelope"]
    )
    assert mime_msg["From"] == "alice@test.com"
    assert mime_msg["To"] == "bob@test.com"
    assert "[SecureMail Encrypted]" in mime_msg["Subject"]

    # Send to spool
    res = MailService.send_smtp_email(
        sender_email="alice@test.com",
        recipient_email="bob@test.com",
        subject="Project Update",
        envelope=enc_res["envelope"],
        force_local=True
    )
    assert res["success"] is True
    assert res["message_id"] != ""

    # Verify message in inbox spool
    inbox = MailService.list_inbox(recipient_email="bob@test.com")
    assert len(inbox) >= 1
    spooled_msg = inbox[0]
    assert spooled_msg["recipient_email"] == "bob@test.com"
    assert json.loads(spooled_msg["envelope_json"])["algorithm"]["encryption"] == "AES-256-GCM"
